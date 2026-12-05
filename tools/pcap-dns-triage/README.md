# DNS-port shell triage

An offline, dependency-free packet summary for the public Wireshark `dns-remoteshell.pcap` example. It separates normal DNS over UDP/53 from an interactive TCP/53 stream, then reports packet-level printable data for the latter.

```powershell
python tools/pcap-dns-triage/inspect_pcap.py path\to\dns-remoteshell.pcap
```

For downstream case tooling, add `--format json`. The JSON records frame/time/address metadata,
DNS questions, packet counts, the capture SHA-256 and a SHA-256 plus byte count for TCP/53 payloads.
It omits payload text by default. Use `--include-payload` only when the local review needs a printable
packet preview:

```powershell
python tools/pcap-dns-triage/inspect_pcap.py path\to\capture.pcap --format json
python tools/pcap-dns-triage/inspect_pcap.py path\to\capture.pcap --format json --include-payload
```

Output goes to stdout so it can be redirected or piped by the analyst. The tool still does not reassemble
TCP streams, so individual previews are not complete application sessions. Treat JSON as sensitive
capture output because it includes network addresses; opt-in payload previews can expose additional data.

The capture is hosted by the [Wireshark SampleCaptures page](https://wiki.wireshark.org/SampleCaptures) and is not redistributed here. The script accepts classic PCAP with Ethernet link type and IPv4. It does not handle PCAPNG, IPv6, TCP stream reassembly, or protocol attribution beyond parsing DNS questions carried in UDP. The analyst should use Wireshark or another maintained dissector for full packet validation.

The worked example is [DNS-PORT-SHELL-001](../../incidents/network/DNS-PORT-SHELL-001.md). Its evidence class is public sample capture; it is neither a live incident nor lab-generated telemetry.
