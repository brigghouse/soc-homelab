# SOC Home Lab — Active Directory + Sysmon + Wazuh

A small, fully virtualised Security Operations Centre lab: a Windows Active Directory domain sends Sysmon and Windows Security telemetry to a Wazuh SIEM. I generate attacker-like activity, build detections mapped to **MITRE ATT&CK**, triage the alerts and write incident reports.

> Status: in progress. On 2026-12-04, WAZUH01 manager, indexer, dashboard and Filebeat were confirmed active after stale-lock recovery. DC01 agent 001 connected. Harmless lab simulations produced persisted custom-rule 100120 (Sysmon encoded PowerShell) and 100110 (disabled account creation) alerts; cleanup generated the expected deletion event. Redacted cases LAB-OBS-001 and LAB-OBS-002 document evidence and limits. WS01 remains disconnected; these are lab results, not production telemetry or a statistical false-positive evaluation.

For a fast review, start with the [featured SOC projects](docs/portfolio-showcase.md).
The [Wazuh evidence note](docs/evidence/wazuh-manager-logtest-2026-12-04.md) records service health and observed rule matches; the [dashboard API access repair](docs/evidence/wazuh-api-access-restored-2026-12-04.md) records authenticated API verification. The redacted analyst cases are [LAB-OBS-001](incidents/lab-observed/LAB-OBS-001-encoded-powershell.md) and [LAB-OBS-002](incidents/lab-observed/LAB-OBS-002-temporary-account.md). The [dashboard check](docs/evidence/wazuh-dashboard-online-2026-12-04.md) records frontend status.

## Why this lab

Junior SOC work is mostly: read logs, triage alerts, tell a true positive from a false one, and write it up clearly. This lab lets me practise all four end to end on infrastructure I built and control.

## Architecture

```
                 VirtualBox NAT Network "LabNet" 10.10.10.0/24 (gateway 10.10.10.1)
   ┌───────────────────────┬────────────────────────┬────────────────────────┐
   │                       │                        │                        │
┌──┴────────────────┐  ┌───┴───────────────────┐  ┌──┴─────────────────────┐
│ DC01              │  │ WS01                  │  │ WAZUH01                │
│ Windows Server    │  │ Windows 10/11         │  │ Ubuntu Server 24.04    │
│ AD DS + DNS       │  │ domain-joined client  │  │ Wazuh manager,         │
│ 10.10.10.10       │  │ 10.10.10.30           │  │ indexer, dashboard     │
│ Sysmon + agent    │  │ Sysmon + agent        │  │ 10.10.10.20            │
└───────────────────┘  └───────────────────────┘  └────────────────────────┘
          domain: lab.local          agents ──(1514/1515 TCP)──▶ manager
```

| VM | OS | vCPU | RAM | Disk |
|---|---|---|---|---|
| DC01 | Windows Server 2022 (evaluation) | 2 | 4 GB | 50 GB dynamic |
| WS01 | Windows 10/11 (evaluation) | 2 | 4 GB | 50 GB dynamic |
| WAZUH01 | Ubuntu Server 24.04 LTS | 4 | 8 GB | 50 GB dynamic |

Details: [docs/01-architecture.md](docs/01-architecture.md)

## What's inside

| Path | What it is |
|---|---|
| [`scripts/host/`](scripts/host) | Creates the VirtualBox NAT network from the host |
| [`scripts/host/Get-SocLabStatus.ps1`](scripts/host/Get-SocLabStatus.ps1) | Read-only host inventory for the three lab VMs and `LabNet` |
| [`scripts/dc/`](scripts/dc) | Promotes DC01, creates OUs/users/groups, enables advanced auditing |
| [`scripts/client/`](scripts/client) | Joins WS01 to the domain |
| [`scripts/common/`](scripts/common) | Installs Sysmon and the Wazuh agent, enables PowerShell logging |
| [`configs/sysmon/`](configs/sysmon) | My Sysmon configuration, tuned for this lab |
| [`configs/wazuh/`](configs/wazuh) | Agent log collection and **custom detection rules** (`local_rules.xml`) |
| [`detections/`](detections) | **Detections as code**: 13 Sigma rules with unit tests, CI and Splunk/Elastic conversions |
| [`docs/07-public-replay.md`](docs/07-public-replay.md) | Rules replayed in CI against 13 public OTRF recordings (78,909 events): the first run found three misses, now fixed, and no unexpected matches |
| [`simulations/`](simulations) | Harmless activity generator that triggers each detection |
| [`incidents/`](incidents) | Report template, two redacted Wazuh lab-observed cases, seven [public-dataset analyst cases](incidents/public-dataset/README.md) (DCSync, LSASS dumps, fileless Run key, remote WMI, phishing), one public-PCAP investigation, and clearly labelled tabletop exercises |
| [`docs/06-shift-operations.md`](docs/06-shift-operations.md) | Analyst queue, prioritisation, case decisions and shift handover; the included exercise pack is explicitly tabletop/synthetic |
| [`tools/hybrid-identity-case-correlator/`](tools/hybrid-identity-case-correlator) | Offline, explainable identity-event correlation into an analyst case |
| [`tools/wazuh-evidence-bundler/`](tools/wazuh-evidence-bundler) | Privacy-minimized case stub from a local Wazuh JSONL export, with source-line references and an input fingerprint |
| [`tools/email-triage/`](tools/email-triage) | Offline first-pass triage of a reported `.eml`: authentication, sender identities, defanged links, attachments, verdict with reasons; 93 of 100 held-out real phishing samples flagged, with the 7 misses explained |
| [`tools/pcap-dns-triage/`](tools/pcap-dns-triage) | Dependency-free offline packet summary for DNS-over-UDP and suspicious interactive data on TCP/53; text or versioned JSON output, with payload content omitted from JSON unless explicitly requested |
| [`examples/hybrid-identity.jsonl`](examples/hybrid-identity.jsonl) | Synthetic identity telemetry; no real account data |
| [`docs/`](docs) | Build guide, detections, simulations |

Host-side inventories are in [`docs/evidence/`](docs/evidence). The [`WAZUH01 first-boot note`](docs/evidence/wazuh-first-boot-2026-12-04.md) records that Ubuntu reached its login prompt; the [`dashboard recheck`](docs/evidence/wazuh-dashboard-recheck-2026-12-04.md) records the failed HTTPS response while preserving the distinction between an open TCP port and a healthy SIEM.

## Detections

Seven alerting rules in `local_rules.xml`; an eighth, 100100, is the base rule that tags each
failed logon so 100101 can count them.

| Rule ID | Detection | ATT&CK | Level |
|---|---|---|---|
| 100101 | Multiple failed logons for the same account | T1110 Brute Force | 10 |
| 100110 | New user account created | T1136 Create Account | 8 |
| 100111 | Account added to a privileged group | T1098 Account Manipulation | 12 |
| 100120 | PowerShell launched with an encoded command | T1059.001 PowerShell | 10 |
| 100121 | Scheduled task created from the command line | T1053.005 Scheduled Task | 8 |
| 100122 | Domain admin / group discovery commands | T1069.002 Domain Groups | 5 |
| 100130 | Registry Run key persistence | T1547.001 Run Keys | 10 |

How each rule works and how I tested it: [docs/03-detections.md](docs/03-detections.md)

## Queue and shift handover

The [analyst workflow](docs/06-shift-operations.md) defines queue fields, exercise priorities, disposition language and minimum handover information. Two tabletop packs are under [`incidents/exercises/`](incidents/exercises); they include AD/Sysmon queue triage and hybrid-identity correlation with acknowledged handover. They are not Wazuh telemetry or lab-observed incidents. Two separate Wazuh lab-observed cases are published; broader queue-level review on an observed export remains open.

### Portable detections (Sigma)

[![detections](https://github.com/brigghouse/soc-homelab/actions/workflows/detections.yml/badge.svg)](https://github.com/brigghouse/soc-homelab/actions/workflows/detections.yml)

The same ideas, plus credential-access coverage (Kerberoasting, DCSync, LSASS access), written as **13 Sigma rules** in [`detections/`](detections). Each rule is validated with `sigma check`, unit-tested against true- and false-positive events with pytest, and converted to Splunk SPL and Elastic queries in CI.

## Hybrid identity case correlator

The offline [case correlator](docs/05-hybrid-identity-case-correlator.md) turns normalized sign-in and identity-audit events into evidence-linked JSON and Markdown. It records an explicit, operator-supplied evidence class (default `unspecified`); this is not independently verified. Its sample input is synthetic and its score is a heuristic, not a probability or compromise verdict. It has no tenant or SIEM connection and takes no response actions.

## Quick start

1. Follow the [build guide](docs/02-build-guide.md) (≈ 4–6 hours the first time).
2. Copy [`configs/wazuh/local_rules.xml`](configs/wazuh/local_rules.xml) to the manager and restart it.
3. On WS01 run `simulations\Invoke-LabSimulation.ps1 -Scenario All`, then `-Scenario Cleanup`.
4. Investigate the alerts in the Wazuh dashboard and write a report with [`incidents/TEMPLATE.md`](incidents/TEMPLATE.md).

## Safety

Everything here runs **only inside this isolated lab**. The simulations are benign (they run `whoami`, create and delete a test user, etc.) and each one has a cleanup step. Never point them at a network you don't own.

## Progress (2026-12-04)

- **Implemented:** isolated LabNet and three VM definitions; AD, Sysmon/Wazuh setup scripts; 13 Sigma detections and portable query conversions; custom Wazuh rules; evidence bundler and queue reviewer.
- **Lab-observed:** WAZUH01 manager/API and dashboard recovery; DC01 agent 001 generated two redacted, source-linked cases (encoded PowerShell and temporary account lifecycle). The tested normal PowerShell near-miss did not match rule 100120 in one small sample.
- **Open:** WS01 remains offline; the latest host-side Guest Control attempt did not start and its VM console stayed black; no third observed case or observed-export queue review yet. One near-miss is not a quality-rate estimate.
- **Not claimed:** production SOC telemetry, Azure Sentinel deployment, or a measured candidate percentile.
- [x] Architecture diagram (present in this README and `docs/01-architecture.md`)
- [ ] Record a 3-minute video walkthrough

## Skills demonstrated

Active Directory · Windows Server · Sysmon · Wazuh (SIEM/XDR) · Sigma · Splunk SPL · Elastic/ECS · CI with GitHub Actions · log analysis · detection engineering · MITRE ATT&CK · incident reporting · PowerShell · VirtualBox networking

## License

[MIT](LICENSE)

### Shift queue quality review

A small read-only [queue review helper](tools/shift-queue-review/) checks required case fields, duplicate queue IDs, priority labels, recorded dispositions and handover notes. It keeps exercise packs explicitly synthetic and warns against deriving operational SLA or analyst-performance claims from them. It validates record hygiene only; a clean report does not prove event provenance, detection accuracy or SIEM health.
