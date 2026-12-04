# SHIFT-002 — hybrid identity correlation and handover

> **Synthetic exercise only.** This exercise uses the reserved test identity and event IDs in [`examples/hybrid-identity.jsonl`](../../examples/hybrid-identity.jsonl). It is not a tenant export, provider alert, SIEM record, real incident, or observed handover. `CASE-SYN-HYB-001` is an exercise case ID; the input contains no SIEM alert ID.

## Objective

Connect the offline identity correlator to queue triage and shift handover. The analyst must keep a high-concern sequence open while source identity, authorization and session control remain unknown. Priority P1 and the 09:35Z due time are exercise prompts, not a production policy or measured SLA.

## Exercise record

Use [`shift-002-hybrid-identity.csv`](shift-002-hybrid-identity.csv) as the queue row. It intentionally records `Undetermined`, distinguishes `CASE-SYN-HYB-001` from a provider alert, and leaves host context as `Not supplied`. The identity correlator is documented at [`docs/05-hybrid-identity-case-correlator.md`](../../docs/05-hybrid-identity-case-correlator.md).

The exercise marks this P1 because the supplied sequence includes a role grant after a high-risk sign-in. A real analyst must apply the organisation's impact and priority policy; the exercise label is not a response target.

The fixture contains:

| UTC | Event ID | Supplied event | Analyst interpretation |
|---|---|---|---|
| 09:02 | `evt-001` | MFA denied for the test actor from `198.51.100.41` | Context for review; does not establish an unsolicited prompt |
| 09:08 | `evt-002` | High-risk successful sign-in by the same normalized actor and address | Higher concern; session/device and user context are absent |
| 09:21 | `evt-003` | `role_grant` by the same actor | Privilege-change sequence; approval and target-member context are absent |
| 10:30 | `evt-004` | Low-risk sign-in by a different test actor | Separate fixture control; do not attach it to this case or treat non-match as proof of benignity |

The configured rule logic would match the first two-event sequence and the sign-in-to-role-change sequence. This is a reading of the published rules and fixture, not a recorded execution result or an alert emitted by a SIEM. The score is an uncalibrated triage heuristic; it is not a probability or incident verdict.

## Evidence assessment

**Supporting the need to investigate:** three linked fixture events; a successful high-risk sign-in follows an MFA denial; a role grant follows that sign-in within the configured window.

**Contrary or limiting evidence:** all rows are synthetic; actor, address and timestamps are supplied fixture values; no original provider records, device/session identifiers, user confirmation, change ticket, target-member confirmation or independent sign-in history is available. The shared address is not proof that one person controlled both events.

**Disposition:** `Undetermined`. Preserve the case as open. Do not disable an account, revoke sessions or claim compromise from these fixtures.

## Handover rehearsal

**Outgoing analyst — Analyst A:** “I am handing over `CASE-SYN-HYB-001`, exercise queue item `Q-IAM-001`. The fixture links `evt-001`, `evt-002` and `evt-003`; authorization, actor control and source authenticity are unknown. No response action was taken. Analyst B owns the next step: verify those IDs in an authorized source export, check device/session context and the role-change approval, then update the evidence for and against. Exercise target is 09:35Z; it is not an SLA. Keep the disposition Undetermined.”

**Receiving analyst — Analyst B:** “I accept `CASE-SYN-HYB-001` and `Q-IAM-001`. I will verify the three source IDs, confirm the sign-in session and role-change approval, record contrary evidence and missing context, and report back by the exercise target. The case remains open and Undetermined; no containment is authorized by this fixture.”

This is scripted exercise text, not evidence that real analysts performed or accepted a handover.

## Review and boundary

The [`shift-queue-review`](../../tools/shift-queue-review/README.md) can review the CSV's queue-field hygiene. Because the row is labelled `SHIFT-002`, its report must not be used to infer operational SLA, MTTA, MTTR, alert volume or analyst performance. A clean queue review cannot validate the fixture, the correlation rules, a source event or SIEM ingestion.

For a shareable parser report, use the correlator's `--redact-identities` option and inspect the remaining event IDs, source names, timestamps and fingerprints before publication. The test identity is synthetic, but the same review is required for authorized real exports.
