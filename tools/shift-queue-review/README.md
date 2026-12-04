# Shift queue review helper

Read-only CSV hygiene reviewer for tabletop or lab case queues. It checks the required queue contract, duplicate IDs, priority labels, disposition values, and handover notes for open items. It summarizes the supplied rows without treating them as verified telemetry.

```powershell
python tools/shift-queue-review/review_queue.py incidents/exercises/shift-001-queue.csv
python tools/shift-queue-review/review_queue.py incidents/exercises/shift-001-queue.csv --output review.md
```

If rows carry an `exercise_id`, the report explicitly suppresses operational interpretation of SLA, MTTA, MTTR, alert volume, and analyst performance. Relative `T+` exercise markers are never parsed as timestamps. An `Undetermined` decision is distinct from guidance such as “Benign true positive if the event matches”; the helper reports guidance text as not yet a recorded disposition.

This utility checks queue hygiene only. It cannot validate the original event, whether a rule fired correctly, the analyst's conclusion, or SIEM connectivity. A clean report is not evidence that the queue represents real incidents.
