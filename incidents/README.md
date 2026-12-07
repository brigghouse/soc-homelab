# Incident reports

One file per investigation, named `INC-001-<short-name>.md`, written from **real alerts generated in this lab** with [`TEMPLATE.md`](TEMPLATE.md). Screenshots go in `img/`.

The template follows the queue and handover contract in [`docs/06-shift-operations.md`](../docs/06-shift-operations.md). `incidents/exercises/` contains tabletop cards for practice; those cards are not incident reports and must not be listed below as lab-observed cases.

Available practice packs: [SHIFT-001, AD/Sysmon queue triage](exercises/SHIFT-001-answer-key.md) and [SHIFT-002, hybrid-identity correlation and shift handover](exercises/SHIFT-002-hybrid-identity.md). Both are explicitly synthetic exercises.

For a local Wazuh JSONL export, [`tools/wazuh-evidence-bundler/`](../tools/wazuh-evidence-bundler) can create a privacy-minimized case stub with line references and an input fingerprint. Keep the original export protected and outside Git unless it has been reviewed and redacted. The bundler does not assign priority or disposition; complete this incident template from the source records.

| ID | Title | ATT&CK | Verdict |
|---|---|---|---|
| [LAB-OBS-001](lab-observed/LAB-OBS-001-encoded-powershell.md) | Benign encoded PowerShell detection validation | T1059.001, T1027 | Benign true positive — authorized lab simulation |
| [LAB-OBS-002](lab-observed/LAB-OBS-002-temporary-account.md) | Temporary disabled account creation and cleanup | T1136 | Benign true positive — authorized lab simulation |

Public-dataset cases (OTRF recordings and a Phishing Pot sample, not lab-observed): seven analyst cases in [`public-dataset/`](public-dataset/README.md), covering DCSync, two LSASS dumps, fileless Run key persistence, remote WMI account creation, domain group discovery and a reported phishing email, each with a near miss or an alternative explanation.

Suggested first three:

1. **INC-001** — Failed-logon burst on `LAB\hprice` (T1110)
2. **INC-002** — Encoded PowerShell on WS01 (T1059.001) — decode it and show the matching 4104 event
3. **INC-003** — Local account created and added to Administrators (T1136 + T1098) — one incident, two alerts, correlated
