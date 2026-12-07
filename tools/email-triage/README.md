# Email triage: first pass on a reported email

A user reports a suspicious email; the L1 analyst has to decide quickly whether it is phishing and what to do about it. `triage_eml.py` writes that first pass down so it is the same every time:

1. Read SPF, DKIM and DMARC from `Authentication-Results`.
2. Compare the sender identities: From, Return-Path, Reply-To and the display name.
3. List every link and attachment **without opening, fetching or rendering anything**. Links are printed defanged (`hxxps://example[.]com`).
4. Give a verdict with the reasons and their weights.

The verdict is `malicious`, `suspicious` or `no indicators`. It is never "safe": a clean result means this checklist found nothing, and the analyst still decides.

```bash
python triage_eml.py reported.eml          # readable report
python triage_eml.py reported.eml --json   # for a case or a SOAR step (links defanged)
```

No dependencies beyond the Python standard library.

## What it checks

| Signal | Weight | Why it matters |
|---|---:|---|
| DMARC fail | 3 | The From domain says this server may not send for it |
| Brand in display name, address not on that brand's domains | 3 | "PayPal Service" from a domain PayPal doesn't own |
| From domain is not a real internet domain | 3 | e.g. `correios666681065`: no registrable domain, so nobody can be held to it |
| Risky attachment (`.html`, `.iso`, `.lnk`, `.one`, macros, double extension, archives) | 3 | Common ways to deliver malware or a local phishing page |
| Reply-To on a different domain | 2 | Replies go to the attacker even if the From looks right |
| Default `*.onmicrosoft.com` sender | 2 | Free Microsoft 365 trial tenants are widely abused |
| Link warnings (IP host, `user@host` trick, shortener, look-alike characters, text shows one domain and goes to another) | 2 | Plain HTTP is shown but not scored: it is common in legitimate tracking links |
| SPF fail/softfail without DKIM, or DKIM fail | 1–2 | |
| No passing authentication at all; Return-Path mismatch without DMARC alignment; urgency wording (EN/ES/PT) | 1 | Weak alone, useful together |

Score ≥ 5 is `malicious`, 2–4 is `suspicious`.

## Results on real phishing

Evaluated on 150 samples from [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) (CC BY-NC 4.0, honeypot-collected), pinned by commit and SHA-256 in [`eval/manifest.json`](eval/manifest.json). Samples are downloaded at run time, not stored here.

| Split | Samples | Malicious | Suspicious | No indicators |
|---|---:|---:|---:|---:|
| Dev (used while writing the rules) | 50 | 42 | 6 | 2 |
| Held-out (run once after the rules were frozen) | 100 | 48 | 45 | **7** |

So 93 of 100 held-out phishing emails were flagged. Read this with three limits:

- **There are no benign emails in this corpus**, so this is a detection rate, not a false-positive rate. The only benign checks are three synthetic near misses in the tests (a newsletter sent through an email service provider, an IT password-expiry notice, a real Microsoft security notice). They pass, but three hand-made emails don't measure how noisy the tool would be on a real inbox.
- The corpus is mostly Portuguese, German and English consumer phishing; business email compromise is under-represented.
- `python eval/evaluate.py --check` fails CI if the counts change, so any change to the weights has to update [`eval/expected.json`](eval/expected.json) on purpose.

### What the 7 misses have in common
All 7 pass SPF, DKIM and DMARC. They come from real, correctly configured domains (one is a Gmail address). Most likely these are compromised mailboxes or domains the attacker registered and set up properly; the sample alone can't tell which. Authentication proves which domain sent the message, not that the domain is trustworthy. Catching these needs signals this tool doesn't have: domain age, reputation and URL detonation in a sandbox. One idea seen in the held-out set but **not** added, because adding it after looking would inflate the held-out score: links that carry the recipient's address in Base64 for tracking. It goes in the next dev round.

A worked case using this tool: [PUB-007](../../incidents/public-dataset/PUB-007-phishing-userinfo-url.md).
