# 06 — SOC queue, ticket and shift handover

## Purpose and evidence boundary

This workflow makes the analyst's operational work reviewable: prioritise a queue, open or link cases, record a decision, and hand unresolved work to the next analyst. The included `incidents/exercises/shift-001-queue.csv` is a **tabletop exercise fixture**. It is not a Wazuh export, measured alert data, a lab execution, or a production incident. Relative `T+` times are exercise prompts, not timestamps from a real system.

Use this as a rehearsal until Wazuh alert ingestion is verified. For a lab-observed queue, replace each exercise row with the source alert ID and exact UTC timestamp, preserve the raw alert export and simulation log, and link the evidence in the incident record. Never silently turn an exercise answer into an observed verdict.

## Queue contract

Each queue item should carry:

| Field | Analyst use |
|---|---|
| `queue_id`, `case_id` | Stable work-item ID and parent incident; related alerts share one case where evidence supports it. |
| `source`, `alert_id`, `rule_id`, `rule_level` | Trace back to the SIEM record and detection logic. Exercise rows mark alert IDs as `EXERCISE-*`. |
| `first_seen_utc`, `last_seen_utc`, `host`, `account` | Establish the time window and scope. Exercise times are relative. |
| `priority`, `status`, `owner` | Make queue order and responsibility explicit. |
| `evidence_for`, `evidence_against`, `decision` | Preserve the reasoning and competing explanations, not only the verdict. |
| `next_action`, `due_by`, `handover_note` | Let another analyst continue without repeating pivots or guessing what remains. |

### Exercise priority model

These are training assumptions only; a real SOC must use its contract, impact model and escalation policy.

| Priority | Exercise response target | Example |
|---|---:|---|
| P1 | Acknowledge within 15 minutes; immediate escalation | Unapproved privileged access or active high-impact compromise indicator |
| P2 | Acknowledge within 30 minutes; investigate during current shift | Encoded execution, suspicious persistence, or unresolved account activity |
| P3 | Acknowledge within 4 hours; document and monitor | Low-impact discovery with a plausible approved explanation |
| Informational | No incident SLA in this exercise; link to parent case | Duplicate/related alert with no independent evidence |

Priority is set by business impact and evidence, not by Wazuh rule level alone. Keep disposition and priority separate: an alert can be a correctly fired detection of benign authorized activity.

## Triage and case workflow

1. **Acknowledge:** assign an owner, record the alert ID, rule, first-seen time and current priority.
2. **Scope:** pivot around the same host, account and time window. Record which data sources are present and which are missing.
3. **Corroborate:** check the raw Windows/Sysmon events and the simulation log or approved change record. Treat absence of a log as unknown, not proof of absence.
4. **Decide:** use `true positive`, `benign true positive`, `false positive`, or `undetermined`. State evidence for and against. A rules match alone does not prove malicious intent.
5. **Respond or escalate:** note actions taken separately from recommended actions. Do not perform disruptive containment in this lab exercise.
6. **Handover:** unresolved cases must include owner, current hypothesis, evidence already checked, next query/action, urgency and a due time. The receiving analyst acknowledges ownership.
7. **Close:** link the evidence, decision, cleanup result and detection improvement. Reopen if new evidence changes the assessment.

## Handover minimum

At shift end, give the next analyst a queue ordered by priority and due time. For every open item include:

- case and alert IDs, host/account, first/last seen, priority and owner;
- verified facts, evidence against the current hypothesis, and missing telemetry;
- queries, event IDs and time ranges already checked;
- actions completed, actions not taken, and reason;
- one concrete next step with an owner and due time;
- explicit acknowledgement by the receiving analyst.

## Exercise

Use [`incidents/exercises/shift-001-queue.csv`](../incidents/exercises/shift-001-queue.csv) as a 30-minute AD/Sysmon queue drill. Sort by priority, walk each disposition, then deliver a two-minute handover for the two unresolved items. Expected decisions and rationale are in [`incidents/exercises/SHIFT-001-answer-key.md`](../incidents/exercises/SHIFT-001-answer-key.md). For an identity-specific rehearsal, use [`SHIFT-002`](../incidents/exercises/SHIFT-002-hybrid-identity.md) and its queue row; it links the synthetic correlator fixture to evidence assessment and an acknowledged handover. Both packs are intentionally synthetic and are not telemetry evidence.

## Exit criteria for a lab-observed version

- [ ] Wazuh manager and agent health confirmed with source output and versions.
- [ ] At least one alert captured with raw event, source ID and UTC timestamp.
- [ ] Queue item linked to its actual rule and run log; no invented alert fields.
- [ ] Analyst decision supported by evidence for and against.
- [ ] Handover preserves unresolved work and a clear next action.
- [ ] Cleanup documented and artifacts checked for secrets or personal data.

## Queue hygiene helper

Run [`tools/shift-queue-review`](../tools/shift-queue-review/) against an exercise or analyst queue to check required fields, duplicate IDs, allowed disposition labels and handover notes. The helper flags guidance text that has not become a recorded analyst disposition. On exercise-tagged queues it explicitly warns against inferring operational SLAs, MTTA, MTTR or analyst performance. It does not validate SIEM source events or replace analyst review.

When Wazuh alert ingestion is available, [`tools/wazuh-evidence-bundler`](../tools/wazuh-evidence-bundler/) can index a local JSONL export by source line and alert ID, hash the exact export, and create an unassessed case stub. It omits raw logs and common identifying fields from the bundle. Preserve the unmodified source export under appropriate local access controls; a hash alone does not establish authenticity or chain of custody.
