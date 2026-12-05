# DNS-PORT-SHELL-001 — Interactive Windows shell observed on TCP/53

> **Evidence class:** analysis of a public sample PCAP. This is not user-owned telemetry, a lab-generated event, or a confirmed incident in a live environment.

| Field | Value |
|---|---|
| Case ID | DNS-PORT-SHELL-001 |
| Source | Wireshark SampleCaptures, `dns-remoteshell.pcap` |
| Capture timestamp | 2005-01-14 01:50:42Z (UTC; packet timestamp in frame 22) |
| Capture size / SHA-256 | 25,005 bytes / `8c89c0d2d5b91695a03d05a451897f583a99d2379afac0822af0d8f390163d95` |
| Assessment | Suspicious interactive shell over TCP port 53; unauthorized activity is not established by this capture alone |
| Disposition | Escalate for host and change-context pivots; do not label a confirmed compromise without corroboration |

## Executive summary

The capture contains ordinary DNS query/response traffic over UDP/53 and, separately, a TCP session using server port 53. In that TCP session, the server sends a Windows XP command-shell banner, the client issues `dir`, the server returns a directory listing, and the client sends `exit`. This is strong packet evidence of an interactive shell transported over a port commonly associated with DNS. It is not evidence that the bytes are DNS tunnelling, that the session was unauthorized, or that a present-day host is affected.

The distinction matters: a port number does not identify the application protocol. A permissive firewall rule for TCP/53 can carry non-DNS application data.

## Evidence and timeline

| Frame | UTC | Packet-level observation | Analyst interpretation |
|---:|---|---|---|
| 2, 4 | 01:50:16.501–16.504 | Reverse DNS query and response over UDP/53 | Baseline DNS protocol use in the sample |
| 7–10 | 01:50:19.113–19.442 | A/response queries over UDP/53 | More normal DNS traffic; distinct from the later TCP conversation |
| 18 | 01:50:41.981 | TCP client `192.168.1.3:1396` to `192.168.1.2:53`; six NUL bytes in payload | TCP flow to destination port 53 begins carrying non-DNS bytes |
| 22 | 01:50:42.040 | Reverse direction sends `Microsoft Windows XP [Version 5.1.2600]` and `C:\>` prompt | Strong indicator of a command shell on the server side of this captured flow |
| 25 | 01:50:44.334 | Client payload `dir` | Interactive command sent to the shell |
| 28, 32 | 01:50:44.370–44.508 | Server returns `dir` echo and a Windows directory listing | Command response confirms interactive request/response behavior |
| 35 | 01:50:47.268 | Client payload `exit` | Client terminates the command session |

Capture-local RFC1918 addresses are retained to make packet pivots reproducible. They do not identify real-world owners. The listed timestamps and frames were parsed from the sample; the source page itself notes frame 22 as the DNS-port remote-shell anomaly.

## Triage decision

**Why escalate:** TCP/53 carries printable command-shell text and an interactive command/response sequence. That is inconsistent with ordinary DNS application framing and merits investigation in an environment where this traffic is unexpected.

**What remains unknown:** asset ownership, whether the listener was authorized, process lineage, user identity, prior access method, command intent, broader network scope, and whether the capture was altered before publication. The old Windows XP banner dates this sample to 2005; this is a teaching artifact, not a current threat indicator.

**Confidence:** high that the captured TCP flow contains a Windows command shell; undetermined whether the activity was unauthorized or malicious.

## Analyst next steps in a real environment

1. Pivot on the exact TCP five-tuple and time window in firewall, NDR, and endpoint telemetry; verify whether TCP/53 is expected between these assets.
2. Identify the listener process and parent process on the destination host; correlate process-creation, service, scheduled-task, and logon records.
3. Review the source host's initiating process, user logon, DNS-client history, and adjacent connections; check whether a proxy, tunnel, or lab tool explains the session.
4. Preserve the original PCAP and its acquisition metadata under the organization's evidence procedure before deeper parsing; this published sample has no chain-of-custody claim.
5. If unauthorized access is corroborated, follow the local incident playbook for containment and credential review. Do not block all TCP/53 solely from this sample; validate business dependencies and policy first.

## Reproduction

The public sample is linked from [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures); its direct download is [dns-remoteshell.pcap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/dns-remoteshell.pcap). Keep the downloaded capture local and verify the displayed SHA-256 before comparing results.

Run the dependency-free packet summary:

```powershell
python tools/pcap-dns-triage/inspect_pcap.py path\to\dns-remoteshell.pcap
python tools/pcap-dns-triage/inspect_pcap.py path\to\dns-remoteshell.pcap --format json
```

The JSON mode omits packet payload text by default and records payload length/hash instead. Add
`--include-payload` only when a local analyst needs printable per-packet previews. The parser only
supports classic PCAP with Ethernet and IPv4, and does not perform TCP stream reassembly. For full
protocol decoding and independent frame verification, open the capture in Wireshark and inspect frames
2, 4, 7–10, 18, 22, 25, 28, 32, and 35.

## Source and limitations

- Wireshark's [SampleCaptures page](https://wiki.wireshark.org/SampleCaptures) lists `dns-remoteshell.pcap` under viruses/worms and describes frame 22 as a DNS anomaly caused by a remote shell riding on the DNS port.
- The capture's internal timestamps, addresses and payloads are evidence about this file only. The source page and this case do not establish collection context, authorization, host identity, or present-day relevance.
- This write-up makes no attribution and does not infer malware family, initial access, persistence, or exfiltration.
