# PUB-007: Customs-fee phishing with a `microsoft.com@host` link

**Evidence class: public dataset.** Phishing Pot `email/sample-1100.eml` (CC BY-NC 4.0, honeypot-collected), pinned in [`eval/manifest.json`](../../tools/email-triage/eval/manifest.json); it is in the held-out split. The honeypot owner's address, which appears in the sample, is not reproduced here.

| Field | Value |
|---|---|
| Case ID | PUB-007 |
| Priority / severity | P3 for one reported email; P2 if users clicked |
| Disposition | **True positive: credential phishing** |
| MITRE ATT&CK | T1566.002 Spearphishing Link; T1036 Masquerading |
| Tool output | [`triage_eml.py`](../../tools/email-triage/triage_eml.py): `MALICIOUS`, score 9 |

## 1. Summary
A Portuguese-language email posing as a customs fee notice ("Taxa Alfandegária", subject: avoid the return of your order) asks the user to pay a pending fee. The link looks like it goes to `www.microsoft.com.br…` but actually goes to a host on a GoDaddy-hosted server. Nothing about the sender authenticates.

## 2. Evidence

| Check | Result | Reading |
|---|---|---|
| From | `Taxa Alfandegaria <avisos@correios666681065>` | Not a real domain: no TLD |
| Reply-To | `notificacoes` | Another non-domain; replies go nowhere traceable |
| SPF / DKIM / DMARC | none / none / none; sender IP 52.159.127.190 | Nothing ties the message to any domain owner |
| Wording | "Evite a devolução… Protocolo pendente" | Urgency plus a fake reference number |
| Links | `hxxps://www[.]microsoft[.]com[.]br-rand9%pt-br@176[.]189[.]202[.]64[.]host[.]secureserver[.]net/acess/?email=…` | **The `user@host` trick:** everything before `@` is ignored by the browser as a user name. The real host is `176.189.202.64.host.secureserver.net`. The `email=` parameter carries the recipient's address, so the page can show it pre-filled |

**Against:** none found. No legitimate customs or postal service sends from a domain without a TLD.

## 3. Response (recommended; nothing was performed)
1. Remove the message from all mailboxes (search by subject `Protocolo pendente` and sender IP 52.159.127.190).
2. Block `*.host.secureserver.net` paths containing `/acess/` at the proxy, and check proxy logs for any visits.
3. If anyone visited: reset their password, revoke sessions, check for new inbox rules and MFA methods.
4. Reply to the reporter: thank them, confirm it was phishing, and say what was done.

## 4. Lessons
- The `user@host` URL is the strongest single signal in this sample and the easiest to explain to a user: "everything before the @ is decoration".
- The same lure family appears in several samples with different numbered "domains" (`correios666681065`, `sistemadeinfracao373552`). Block the infrastructure (sender IPs, link hosts), not the sender string.
- Seven held-out samples passed every authentication check and were missed; see the [tool README](../../tools/email-triage/README.md#what-the-7-misses-have-in-common). Authentication is evidence about who sent it, not about intent.
