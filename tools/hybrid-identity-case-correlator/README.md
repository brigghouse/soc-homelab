# Hybrid identity case correlator

Offline Python MVP that correlates normalized sign-in and identity audit events into an explainable analyst case. It has no network client, tenant credentials, SIEM connector, or response actions.

## Run

From the repository root, with Python 3.10 or later:

```console
python tools/hybrid-identity-case-correlator/case_correlator.py examples/hybrid-identity.jsonl --evidence-class synthetic --out case-out
```

This creates `case-out/case.json` and `case-out/case.md`. The output records `evidence_class: synthetic`; the classification is operator-supplied and the tool cannot independently verify it. If the flag is omitted, output says `unspecified`. The fixture is synthetic. See [the full design and analyst workflow](../../docs/05-hybrid-identity-case-correlator.md).

The score maps to a `triage_priority` for analyst review; it is not an incident disposition or compromise verdict. Output also records the SHA-256 of the exact normalized input file, event counts by source, and configured coverage warnings such as missing sign-in IP/risk fields or duplicate event IDs. The Markdown report separates these checks from analyst evidence and leaves `analyst_disposition` as `not_recorded`.

The input hash identifies the normalized file used for this run; it does not authenticate the provider export or prove chain of custody. Coverage warnings describe this input only. Missing events or fields are unknown, not evidence that the activity was benign.

For a shareable report, add `--redact-identities`. Actors, IPs, and targets receive random, report-local pseudonyms that preserve joins inside that one case; free-text `detail` is omitted. Source `event_id` values stay visible so an authorized analyst can pivot to the preserved export. The redaction key is ephemeral and is not written to the output, so pseudonyms will differ on a later run. Review event IDs and other source labels before publishing; this option is a minimization aid, not a guarantee that an export is anonymous.
