#!/usr/bin/env python3
"""Summarize DNS/UDP and inspect printable packet payloads on TCP/53."""

from __future__ import annotations

import argparse
import hashlib
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path


MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


def read_name(payload: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    cursor = offset
    end: int | None = None
    seen: set[int] = set()
    while True:
        if cursor >= len(payload):
            raise ValueError("DNS name exceeds packet")
        length = payload[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(payload):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | payload[cursor + 1]
            if pointer >= len(payload) or pointer in seen or len(seen) >= 32:
                raise ValueError("invalid or looping DNS compression pointer")
            seen.add(pointer)
            if end is None:
                end = cursor + 2
            cursor = pointer
            continue
        cursor += 1
        if length == 0:
            if end is None:
                end = cursor
            return ".".join(labels) or ".", end
        if length & 0xC0 or cursor + length > len(payload):
            raise ValueError("invalid or truncated DNS label")
        labels.append(payload[cursor : cursor + length].decode("ascii", "backslashreplace"))
        cursor += length


def dns_questions(payload: bytes) -> list[tuple[str, int, int]]:
    if len(payload) < 12:
        raise ValueError("DNS payload shorter than header")
    _txid, _flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    offset = 12
    questions = []
    for _ in range(qdcount):
        name, offset = read_name(payload, offset)
        if offset + 4 > len(payload):
            raise ValueError("truncated DNS question")
        qtype, qclass = struct.unpack("!HH", payload[offset : offset + 4])
        offset += 4
        questions.append((name, qtype, qclass))
    return questions


def stamp(seconds: int, fraction: int, resolution: int) -> str:
    moment = datetime.fromtimestamp(seconds + fraction / resolution, timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def printable(data: bytes, limit: int = 240) -> str:
    sample = data[:limit]
    text = "".join(chr(byte) if byte == 9 or 32 <= byte < 127 else f"\\x{byte:02x}" for byte in sample)
    return text + (" …[truncated]" if len(data) > limit else "")


def inspect(path: Path) -> int:
    data = path.read_bytes()
    if len(data) < 24 or data[:4] not in MAGIC:
        raise ValueError("not a supported classic PCAP file")
    endian, resolution = MAGIC[data[:4]]
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack(endian + "HHIIII", data[4:24])
    digest = hashlib.sha256(data).hexdigest()
    print(f"pcap_version={major}.{minor} snaplen={snaplen} linktype={linktype} bytes={len(data)} sha256={digest}")
    if linktype != 1:
        raise ValueError(f"only Ethernet linktype 1 is supported (capture uses {linktype})")

    offset = 24
    frame = 0
    udp_dns = 0
    tcp_53 = 0
    malformed_dns = 0
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError(f"truncated record header after frame {frame}")
        sec, frac, caplen, wirelen = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        if caplen > snaplen or offset + caplen > len(data):
            raise ValueError(f"invalid captured length at frame {frame + 1}")
        packet = data[offset : offset + caplen]
        offset += caplen
        frame += 1
        if len(packet) < 14 or packet[12:14] != b"\x08\x00":
            continue
        ip = packet[14:]
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            continue
        total_length = struct.unpack("!H", ip[2:4])[0]
        if total_length < ihl or total_length > len(ip):
            continue
        source = socket.inet_ntoa(ip[12:16])
        destination = socket.inet_ntoa(ip[16:20])
        protocol = ip[9]
        transport = ip[ihl:total_length]
        timestamp = stamp(sec, frac, resolution)

        if protocol == 17 and len(transport) >= 8:
            source_port, destination_port, udp_length, _checksum = struct.unpack("!HHHH", transport[:8])
            if (source_port == 53 or destination_port == 53) and udp_length >= 8:
                udp_dns += 1
                payload = transport[8 : min(len(transport), udp_length)]
                try:
                    _txid, flags = struct.unpack("!HH", payload[:4])
                    questions = dns_questions(payload)
                    print(
                        f"frame={frame} utc={timestamp} udp {source}:{source_port}->{destination}:{destination_port} "
                        f"dns_qr={(flags >> 15) & 1} questions={questions} captured={caplen} wire={wirelen}"
                    )
                except (ValueError, struct.error) as exc:
                    malformed_dns += 1
                    print(f"frame={frame} utc={timestamp} udp {source}:{source_port}->{destination}:{destination_port} dns_parse_error={exc}")

        elif protocol == 6 and len(transport) >= 20:
            source_port, destination_port = struct.unpack("!HH", transport[:4])
            tcp_header_length = (transport[12] >> 4) * 4
            if tcp_header_length < 20 or tcp_header_length > len(transport):
                continue
            if source_port == 53 or destination_port == 53:
                tcp_53 += 1
                payload = transport[tcp_header_length:]
                if payload:
                    print(
                        f"frame={frame} utc={timestamp} tcp {source}:{source_port}->{destination}:{destination_port} "
                        f"payload={printable(payload)}"
                    )

    print(f"summary frames={frame} udp_packets_touching_53={udp_dns} tcp_packets_touching_53={tcp_53} malformed_dns={malformed_dns}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path, help="path to a classic Ethernet/IPv4 PCAP file")
    args = parser.parse_args()
    try:
        return inspect(args.pcap)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
