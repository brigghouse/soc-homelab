# Wazuh evidence bundler

Builds a source-linked case stub from a local newline-delimited Wazuh `alerts.json` export. It keeps the original alert file in place, fingerprints its exact bytes, and references alerts by filename, line number and Wazuh alert ID.

```powershell
python tools/wazuh-evidence-bundler/bundle_alerts.py C:\lab-evidence\alerts.jsonl `
  --case-id INC-001 --evidence-class lab-observed --out C:\lab-evidence\INC-001
```

The operator must supply the case ID and evidence class. The program cannot verify that label. Output starts at `case_status: New`, `triage_priority: not_set` and `analyst_disposition: unassessed`; it does not decide whether an event is malicious, assign urgency, or perform containment.

## Data minimization

The case bundle includes the alert ID, UTC timestamp, agent ID, rule ID, rule level, rule groups, source line and input hash. It omits raw log content, `full_log`, usernames, IP values, rule descriptions, agent names and other event payload fields. Keep the original export protected by the lab's access controls; source references allow the analyst to return to it. Do not publish the raw export or case bundle without a separate privacy review.

The hash can show whether the same file bytes are being referenced. It does not authenticate the source or establish chain of custody. Duplicate alert IDs are retained and warned about rather than silently collapsed. Invalid JSON, missing alert IDs, missing rule IDs or invalid timestamps stop bundle creation. Existing output is not overwritten unless `--force` is passed.
