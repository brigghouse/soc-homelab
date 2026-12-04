# SOC portfolio — featured projects

**Reviewed:** 2026-12-04. This page is a recruiter-oriented entry point into six connected SOC tracks. It distinguishes implementation, public-dataset analysis, and isolated-lab observations; none of the work is represented as production SOC employment.

## Featured projects

| Project | What is demonstrated | Evidence and boundary |
|---|---|---|
| **1. Wazuh + AD end-to-end lab** | Windows Security and Sysmon telemetry, custom rules, alert triage, event cleanup and API access recovery | Two DC01 agent-observed cases: [encoded PowerShell simulation](../incidents/lab-observed/LAB-OBS-001-encoded-powershell.md) and [temporary account lifecycle](../incidents/lab-observed/LAB-OBS-002-temporary-account.md). These are controlled lab exercises, not malicious incidents. DC01 was active on the latest API check; WS01 is offline. Guest Control/console access is currently unreliable. |
| **2. Portable Sigma detection engineering** | 13 Sigma rules, Wazuh implementations, Splunk/Elastic query conversions, ATT&CK mapping and true/near-miss fixtures | [Detection repository](../detections/README.md) and [rule configuration](../configs/wazuh/local_rules.xml). Only selected Wazuh scenarios have been observed end-to-end; fixture results do not predict production precision. |
| **3. Microsoft Sentinel detection-as-code** | 18 KQL analytics rules, schema/entity checks, analyst runbooks, mutation coverage and CI validation | [Repository](https://github.com/brigghouse/sentinel-detections-azure), [Global Admin case](https://github.com/brigghouse/sentinel-detections-azure/blob/main/docs/case-studies/global-admin-assignment.md), and [MFA case](https://github.com/brigghouse/sentinel-detections-azure/blob/main/docs/case-studies/mfa-fatigue-review.md). Case studies are fixture-based; no tenant deployment is claimed. |
| **4. Guardrailed alert triage evaluation** | Wazuh/Sigma/ECS input, human-review guardrails, public provenance and a held-out comparison | [Repository](https://github.com/brigghouse/alert-triage-llm) reports 113 public alerts, 91.2% offline-rule accuracy and 2.9% for a small model on a held-out split; its [case review](https://github.com/brigghouse/alert-triage-llm/blob/main/docs/case-studies/public-wmi-review.md) shows attack and benign hand-offs. The dataset uses single-labeller labels and is not a production base-rate study. |
| **5. Hybrid identity case correlator** | Offline correlation into source-linked JSON/Markdown, input fingerprinting, coverage warnings and report-local pseudonyms | [Design and workflow](docs/05-hybrid-identity-case-correlator.md) and [synthetic fixture](../examples/hybrid-identity.jsonl). No live tenant, provider adapter or independently verified evidence class is claimed. |
| **6. MAVLink-to-SOC bridge** | Converts saved, attributed flight-stack findings into a minimized SOC case artifact | [Autonomy security repository](https://github.com/brigghouse/brighouse-autonomy-lab/tree/main/integrations/soc). It is an offline bridge from recorded SITL output, not live flight monitoring or a SIEM connector. |

## Best first three for an SOC application

1. Start with **LAB-OBS-001** to show a full endpoint-to-Wazuh event and the limits of one near-miss.
2. Show **Sentinel detection-as-code** for depth in query validation, runbooks and mutation analysis.
3. Use **guardrailed alert triage** to show measured evaluation, honest failure reporting and human oversight.

Then point to the hybrid identity and MAVLink work as specializations. The [junior SOC evidence matrix](junior-soc-evidence-matrix.md) and [public portfolio benchmark](public-soc-portfolio-benchmark.md) give the gap analysis and peer examples.

## Current evidence gaps

- Add a third Wazuh lab-observed case with a legitimate near-miss and a complete handover after stable DC01 access returns.
- Add an attributable PCAP investigation and use the queue reviewer on a source-labelled observed export.
- Record a three-minute project walkthrough and seek external review of the case notes.
- Confirm all public DOI records and fix the unresolved ResearchGate DOI separately; see the DOI register.

“Top 1%” or “top 0.1%” is not a measured claim: these public examples are not a representative applicant sample. The defensible positioning is a broad, unusually differentiated portfolio with transparent evidence boundaries and an explicit operational-evidence gap.
