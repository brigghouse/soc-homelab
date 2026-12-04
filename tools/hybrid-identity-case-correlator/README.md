# Hybrid identity case correlator

Offline Python MVP that correlates normalized sign-in and identity audit events into an explainable analyst case. It has no network client, tenant credentials, SIEM connector, or response actions.

## Run

From the repository root, with Python 3.10 or later:

```console
python tools/hybrid-identity-case-correlator/case_correlator.py examples/hybrid-identity.jsonl --evidence-class synthetic --out case-out
```

This creates `case-out/case.json` and `case-out/case.md`. The output records `evidence_class: synthetic`; the classification is operator-supplied and the tool cannot independently verify it. If the flag is omitted, output says `unspecified`. The fixture is synthetic. See [the full design and analyst workflow](../../docs/05-hybrid-identity-case-correlator.md).

The score maps to a `triage_priority` for analyst review; it is not an incident disposition or compromise verdict.
