# SOC portfolio — featured projects

**Reviewed:** 2026-12-07. This page is a recruiter-oriented entry point into nine connected SOC tracks. It distinguishes implementation, public-dataset analysis, and isolated-lab observations; none of the work is represented as production SOC employment.

## Featured projects

| Project | What is demonstrated | Evidence and boundary |
|---|---|---|
| **1. Wazuh + AD end-to-end lab** | Windows Security and Sysmon telemetry, custom rules, alert triage, event cleanup and API access recovery | Two DC01 agent-observed cases: [encoded PowerShell simulation](../incidents/lab-observed/LAB-OBS-001-encoded-powershell.md) and [temporary account lifecycle](../incidents/lab-observed/LAB-OBS-002-temporary-account.md). These are controlled lab exercises, not malicious incidents. DC01 was active on the latest API check; WS01 is offline. |
| **2. Portable Sigma detection engineering** | 13 Sigma rules, Wazuh implementations, Splunk/Elastic query conversions, ATT&CK mapping, true/near-miss fixtures, and a CI replay against 13 public OTRF recordings (78,909 events) | [Detection repository](../detections/README.md) and [public replay](07-public-replay.md): the first run found three missed detections, fixed with no unexpected matches. Public lab recordings from 2020, not production precision. |
| **3. Microsoft Sentinel detection-as-code** | 18 KQL analytics rules, schema/entity checks, analyst runbooks, mutation coverage and CI validation | [Repository](https://github.com/brigghouse/sentinel-detections-azure), [Global Admin case](https://github.com/brigghouse/sentinel-detections-azure/blob/main/docs/case-studies/global-admin-assignment.md), and [MFA case](https://github.com/brigghouse/sentinel-detections-azure/blob/main/docs/case-studies/mfa-fatigue-review.md). Case studies are fixture-based; no tenant deployment is claimed. |
| **4. Guardrailed alert triage evaluation** | Wazuh/Sigma/ECS input, human-review guardrails, public provenance and a held-out comparison | [Repository](https://github.com/brigghouse/alert-triage-llm) reports 113 public alerts, 91.2% offline-rule accuracy and 2.9% for a small model on a held-out split; its [case review](https://github.com/brigghouse/alert-triage-llm/blob/main/docs/case-studies/public-wmi-review.md) shows attack and benign hand-offs. The dataset uses single-labeller labels and is not a production base-rate study. |
| **5. Hybrid identity case correlator** | Offline correlation into source-linked JSON/Markdown, input fingerprinting, coverage warnings and report-local pseudonyms | [Design and workflow](docs/05-hybrid-identity-case-correlator.md) and [synthetic fixture](../examples/hybrid-identity.jsonl). No live tenant, provider adapter or independently verified evidence class is claimed. |
| **6. MAVLink-to-SOC bridge** | Converts saved, attributed flight-stack findings into a minimized SOC case artifact | [Autonomy security repository](https://github.com/brigghouse/brighouse-autonomy-lab/tree/main/integrations/soc). It is an offline bridge from recorded SITL output, not live flight monitoring or a SIEM connector. |
| **7. PCAP investigation: shell on TCP/53** | Separates normal DNS/UDP from an interactive Windows shell carried over TCP/53; records packet timeline, evidence, escalation pivots and uncertainty | [DNS-PORT-SHELL-001](../incidents/network/DNS-PORT-SHELL-001.md) and its [offline packet summary](../tools/pcap-dns-triage/). Analysis uses a public Wireshark sample capture, not a live incident or production telemetry. |
| **8. Analyst cases on public recordings** | Seven cases written from the replayed data: DCSync, two LSASS dumps, fileless Run key, remote WMI account creation, domain group discovery, phishing | [Case index](../incidents/public-dataset/README.md). Each states evidence for and against and missing telemetry; no action was performed. |
| **9. Reported-email triage** | Offline `.eml` triage: SPF/DKIM/DMARC, sender identities, defanged links, attachments, verdict with reasons | [Tool](../tools/email-triage/README.md): 93 of 100 held-out Phishing Pot samples flagged; no false-positive rate claimed (no benign corpus). |

## Suggested order for an SOC interview

1. Start with the **public replay**: three rules that passed their unit tests and still missed real attacks, and how that was fixed and gated in CI.
2. Walk through **PUB-001 (DCSync)**: from the 4662 alert to the source workstation through the logon ID, with the time-zone trap.
3. Show **LAB-OBS-001** for an end-to-end endpoint-to-Wazuh event in my own lab, then **DNS-PORT-SHELL-001** for packet-level network reasoning, source attribution, a clear timeline and an appropriately bounded conclusion.
4. Show **Sentinel detection-as-code** for KQL, query validation, runbooks and mutation analysis. Use the alert-triage evaluation as a supporting example of measured failure and human oversight.

Then point to the hybrid identity and MAVLink work as specializations.

## Current evidence gaps

- Add a third Wazuh lab-observed case with a legitimate near-miss and a complete handover, and connect the WS01 agent.
- Rehearse the TCP/53 case in Wireshark with a peer, compare packet-level notes and record external review feedback.

“Top 1%” or “top 0.1%” is not a measured claim: these public examples are not a representative applicant sample. The defensible positioning is a broad, unusually differentiated portfolio with transparent evidence boundaries and an explicit operational-evidence gap.
