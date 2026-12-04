# LAB-OBS-002 — Temporary disabled account creation and cleanup

> **Evidence class:** lab-observed Wazuh alerts from a controlled, reversible AD test. This is not an attack or production incident.

| Field | Value |
|---|---|
| Case ID | LAB-OBS-002 |
| Status | Closed — controlled detection validation |
| Disposition | Benign true positive: account lifecycle rules correctly matched the authorized test |
| Priority | Not assigned; this validation record is not an operational queue item |
| Host / agent | DC01 / Wazuh agent `001` |
| Creation event | 2026-12-04 18:57:57.074Z · Security Event ID `4720` · rule `100110`, level `8` |
| Cleanup event | 2026-12-04 18:57:57.667Z · Security Event ID `4726` · rule `60111`, level `8` |
| ATT&CK | T1136 Create Account |

## Summary

A temporary domain account was created in a **disabled** state, checked, and immediately removed in a `finally` cleanup block. It received no password, was not enabled, and was never added to a group. The account existed only to validate the Wazuh account-creation rule. Wazuh recorded both its creation and deletion from DC01.

## Source records

Both events are in the local manager file `/var/ossec/logs/alerts/alerts.json` and belong to agent `001`:

| UTC timestamp | Event | Wazuh rule | SHA-256 of exact JSON line |
|---|---|---|---|
| `2026-12-04T18:57:57.074+0000` | Security `4720` — account created | `100110` / level `8` | `38daa5a897111fdd37a64a5b4f83fb2347a87108aba2583bd0fcc61901ce89de` |
| `2026-12-04T18:57:57.667+0000` | Security `4726` — account deleted | `60111` / level `8` | `e0e264d61641d798a0c498f3626bcf659cbb6d6769ce92931a94b097ca3c09e` |

Each timestamp matched exactly one record at the time of hashing. The account name is redacted from this public note. The hashes help identify the captured lines but do not establish authenticity or chain of custody. Raw telemetry and the temporary account name remain local.

## Investigation and disposition

### Evidence supporting the detection

- DC01 agent `001` was `Active` before and after this validation.
- The manager recorded Security Event ID `4720` and generated the custom account-creation rule `100110` at level `8`.
- After cleanup, the manager recorded Security Event ID `4726` and rule `60111` at level `8`.
- The operator-run script reported both “created in disabled state” and “removed”; it used `try/finally` and created no password.

### Evidence against malicious activity

- The test ran on the isolated lab domain controller under operator control.
- The account was disabled, had no password, was not put in a privileged group, and was deleted immediately.
- No authentication or other activity by the temporary account occurred.

**Disposition:** benign true positive. The detector matched the intended account-creation event; the activity was authorized and cleaned up.

## Response and closure

- Containment: none required.
- Cleanup: the temporary domain account was removed by the script; the corresponding deletion event was observed. The temporary script was removed from both guest and host.
- Follow-up: validate privileged-group rule `100111` only in the isolated lab, with an equally narrow test and explicit add/remove evidence; do not infer its behavior from this case.

See also [LAB-OBS-001](LAB-OBS-001-encoded-powershell.md) for the encoded PowerShell rule and near-miss.
