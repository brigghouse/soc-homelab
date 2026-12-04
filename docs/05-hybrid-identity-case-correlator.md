# 05 — Hybrid identity case correlator

## Purpose

This offline Python tool turns a normalized JSONL export into an explainable identity investigation. It joins a small number of Entra-style sign-in and audit events, preserves event identifiers and fingerprints, and produces a JSON case plus a Markdown analyst report.

It is a portfolio demonstration and triage aid. The sample data is synthetic; the score is a heuristic, not a probability. The tool does not connect to a tenant or SIEM, make a compromise verdict, or take response actions.

## Run the synthetic example

Requires Python 3.10 or later and no third-party packages:

```console
python tools/hybrid-identity-case-correlator/case_correlator.py examples/hybrid-identity.jsonl --evidence-class synthetic --out case-out
```

The command creates `case-out/case.json` and `case-out/case.md`. Both record the operator-supplied evidence class; the tool does not verify the claim. If omitted, the value is `unspecified`. Output records the SHA-256 of the exact normalized input file, event counts by source, and configured data-quality warnings. The Markdown report leaves analyst disposition unrecorded and keeps data-quality warnings separate from evidence. Do not commit real tenant exports or personal data.

## Input contract

Each non-empty JSONL line requires `timestamp` (ISO 8601 with timezone), `source`, `kind`, `actor`, and `event_id`. Optional fields are `source_ip`, `target`, `detail`, and `risk`. Keep the original export separately and document its source and collection time before relying on normalized events.

## Correlation logic

| Rule | Sequence | Window | Heuristic points |
|---|---|---:|---:|
| HYB-ID-001 | MFA denial followed by successful sign-in for the same actor and source IP | 30 min | 4 |
| HYB-ID-002 | Medium/high-risk successful sign-in followed by a role, credential, or auth-method change by the same actor | 60 min | 6 |

The score is capped at 10. Output calls the mapped band `triage_priority`, never a verdict or disposition: High at 8+, Medium at 4–7, and Informational below 4. This is an uncalibrated review heuristic. Events are grouped by normalized actor and sorted by UTC time; event IDs are included in each signal so an analyst can pivot to source records. A SHA-256 fingerprint covers each canonical normalized JSON row, and another fingerprint covers the exact input file. They detect changes to normalized data; they do not establish source authenticity or chain of custody. Duplicate event IDs, missing source IPs, missing sign-in risk values, or no sensitive identity-change event in the supplied window produce coverage warnings. A missing field or absent event is unknown, not evidence of benign activity.

## Analyst workflow

1. Preserve the original export and record its source, collection time, and time range.
2. Run the parser against an explicitly authorized, minimized export.
3. Pivot on the event IDs in the output and validate the sequence against source records.
4. Check legitimate MFA retries, IP sharing, admin change tickets, clock skew, and missing telemetry.
5. Record the analyst's own verdict, evidence for and against, and next action in the incident ticket.

The parser only suggests sequences for review. It does not establish compromise or authorize account containment. It does not fill in evidence for/against or set an analyst disposition; the analyst must verify the cited event IDs and document those judgments in the case ticket.

## Privacy-minimized sharing

Add `--redact-identities` when creating a report intended for review or sharing outside the analyst's restricted workspace. Actor, source IP, and target values are replaced with random pseudonyms that remain consistent within that run. Free-text `detail` is omitted because normalized free text can contain identifiers the tool cannot reliably detect. Source event IDs remain visible for pivots into the separately preserved export. The random redaction key is not saved, so a later run creates different aliases and cannot be joined to the earlier report by those aliases. Review source IDs, source names, timestamps, and other context before publication; redaction reduces exposure but does not prove anonymity. Preserve raw exports only under the applicable access and retention controls.

## Limitations and next work

- The input is normalized JSONL; there is no vendor-export adapter yet.
- A shared address, duplicate event, missing event, or actor normalization error can change the output.
- The heuristic is not calibrated against an operational population and must not be presented as model accuracy.
- Add parser/rule tests and fixture-based true/near-miss coverage before describing this as validated detection logic.
- Use the report-local pseudonymization option for shareable cases, then review remaining source identifiers.
- Add export adapters only after agreeing on a stable schema and preserving source provenance.
