# LAB-OBS-001 — Benign encoded PowerShell detection validation

> **Evidence class:** lab-observed Wazuh alert from an intentionally generated, harmless endpoint event. This is not a production incident or evidence of malicious activity.

| Field | Value |
|---|---|
| Case ID | LAB-OBS-001 |
| Status | Closed — controlled detection validation |
| Disposition | Benign true positive: the rule correctly matched an authorized simulation |
| Priority | Not assigned; this validation record is not an operational queue item |
| First/last seen (UTC) | 2026-12-04 18:46:36.775Z / 2026-12-04 18:46:36.775Z |
| Host / agent | DC01 / Wazuh agent `001` |
| Rule / level | Custom Wazuh rule `100120` / 10 |
| ATT&CK | T1059.001 PowerShell; T1027 Obfuscated Files or Information |

## Summary

The analyst intentionally ran an encoded PowerShell command on the isolated Windows Server 2022 lab domain controller. The command only printed `SOC-LAB-SIMULATION-2026-12-04`. The active Wazuh agent forwarded the Sysmon process-creation event; the manager wrote a matching level-10 alert. The detection worked as designed. The observed activity was authorized test activity, so it is a benign true positive rather than an attack.

## Source record

- Manager record: `/var/ossec/logs/alerts/alerts.json`, timestamp `2026-12-04T18:46:36.775+0000`, agent `001`, rule `100120`.
- Sysmon source: Event ID `1` (process creation), delivered by the DC01 agent.
- SHA-256 of the exact manager JSON line: `d24236cf0297e840db67a16003f67756f91213aece297f8160f6149bfa93723c`.
- A minimized view of the match and the service/agent checks is in [the Wazuh evidence note](../../docs/evidence/wazuh-manager-logtest-2026-12-04.md). The raw alert stays in the local VM; the public repository contains no raw command line, account name or endpoint IP.

The hash can identify a candidate line in the local file, but by itself does not establish source authenticity or chain of custody. The timestamp, agent ID and rule ID are the lookup fields.

## Investigation and disposition

### Evidence supporting the detection

- The agent was shown as `Active` by `agent_control -l` before and after the simulation.
- The manager alert JSON contains rule `100120`, level `10`, and ATT&CK metadata `T1059.001` / `T1027` at the recorded UTC timestamp.
- The event is a Sysmon process-creation record, matching the detection's documented input.

### Evidence supporting benign test activity

- The operator launched the process intentionally on the isolated lab VM using VirtualBox Guest Control.
- The encoded payload only printed a fixed lab marker; no account, file, registry key, service, scheduled task or network connection was changed by the payload.
- The timestamp aligns with the controlled run. The raw account name and endpoint address were checked locally and are intentionally omitted from this public case.

### Near-miss check and limits

A separate normal PowerShell `-Command` printed `SOC-LAB-NEARMISS-2026-12-04`. The 25 most recent DC01 alerts checked after that run contained routine level-3 process/logon records and no rule `100120` match. That is one near-miss sample, not a measured false-positive rate. I did not validate broader PowerShell variants, parent-process context, or a full script-block event trail.

## Response and closure

- Containment: none; activity was authorized and harmless.
- Cleanup: none required; the payload created no persistent artifacts.
- Disposition: benign true positive. Closed as a test validation, not as a compromise investigation.
- Next work: test the same rule on WS01 after its agent connects; add more encoded/normal PowerShell pairs; preserve source references and analyst rationale for each.

## Reproduction

On an authorized isolated lab endpoint, run the equivalent harmless encoded command:

```powershell
$payload = 'Write-Output "SOC-LAB-SIMULATION-2026-12-04"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
powershell.exe -NoProfile -EncodedCommand $encoded
```

Expected result: the marker prints, Sysmon records Event ID 1, and Wazuh rule `100120` alerts. This command is for the isolated lab only.
