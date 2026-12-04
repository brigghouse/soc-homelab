# INC-XXX — <short title, e.g. "Password guessing against hprice from WS01">

| Field | Value |
|---|---|
| Queue ID / Case ID | Q-XXX / CASE-XXX |
| First seen / last seen (UTC) | YYYY-MM-DD HH:MM:SSZ / YYYY-MM-DD HH:MM:SSZ |
| Priority / response target | P1 / contract or exercise target |
| Status / owner | New / <analyst> |
| Severity | Low / Medium / High / Critical; state the rubric |
| Disposition | True positive / Benign true positive / False positive / Undetermined |
| Hosts / accounts | WS01, DC01 / LAB\... |
| MITRE ATT&CK | Txxxx — <name> |
| SIEM source / alert ID / rule | Wazuh / <source alert ID> / 1001xx |
| Evidence location | <redacted export path and optional SHA-256> |

## 1. Summary
Two or three sentences a manager could read. Separate the alert from the incident assessment; do not infer malicious activity from a rule match alone.

## 2. Detection
- Alert source ID, rule ID/level/description, agent, first/last seen and exact UTC time range.
- Raw event/export location and collection method; record a hash where useful. A hash alone does not prove source authenticity or chain of custody.
- Screenshot of the alert: `![alert](img/INC-XXX-alert.png)`

## 3. Investigation

### Timeline (UTC)
| Time | Host | Source (log / event ID) | What happened |
|---|---|---|---|
| | | | |

### Evidence
- **Evidence for:** relevant fields (user, process, command line, parent process, source IP…).
- **Evidence against / alternative explanation:** include the supporting source record.
- **Missing telemetry / uncertainty:** what could not be checked and why.
- Query used in the dashboard, e.g. `agent.name:WS01 and data.win.system.eventID:4625`
- Indicators: accounts, hashes, registry keys, task names…

### Analysis
Explain how the evidence supports the disposition. If the source record or required context is missing, use `Undetermined` and leave the case open. A benign true positive means the detection matched the event but the activity was authorized or otherwise benign.

## 4. Containment and remediation

### Actions performed in this lab
- <action, owner, time, result; write `None` if no action was taken>

### Recommended production response (not performed)
- <action and approval/owner needed>

## 5. Lessons learned
- Detection gaps or noise found.
- Rule tuning made (link to the commit).
- What you would add next (new log source, new rule).

## 6. Handover / closure
- Current owner and status:
- Concrete next action and due time (UTC):
- Related queue/case IDs:
- Handover summary:
- Receiving analyst acknowledgement:
- Closure reason, cleanup result and evidence links:

> Never substitute a tabletop fixture, synthetic event, public benchmark label, or saved SITL observation for a lab-observed alert. Mark the evidence class clearly and redact personal data/secrets before committing.
