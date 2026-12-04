# Hybrid identity case correlator

Offline Python MVP that correlates normalized sign-in and identity audit events into an explainable analyst case. It has no network client, tenant credentials, SIEM connector, or response actions.

## Run

From the repository root, with Python 3.10 or later:

```console
python tools/hybrid-identity-case-correlator/case_correlator.py examples/hybrid-identity.jsonl --out case-out
```

This creates `case-out/case.json` and `case-out/case.md`. The fixture is synthetic. See [the full design and analyst workflow](../../docs/05-hybrid-identity-case-correlator.md).
