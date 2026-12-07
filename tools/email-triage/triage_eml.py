"""Offline first-pass triage of a reported email (.eml).

What an L1 analyst does first with a user-reported email, written down so
it is repeatable: read the authentication results, compare the sender
identities, list every link and attachment without opening them, and
explain the verdict with reasons. Nothing is fetched, rendered or executed;
links are printed defanged.

The verdict is one of ``malicious``, ``suspicious`` or ``no indicators``.
It is never "safe": absence of indicators is not proof, and the analyst
still decides.

Usage:
    python triage_eml.py MESSAGE.eml [--json]
"""
from __future__ import annotations

import argparse
import email
import hashlib
import html
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
    ".lnk", ".iso", ".img", ".vhd", ".one", ".html", ".htm", ".svg", ".docm", ".xlsm",
    ".pptm", ".jar", ".msi", ".ps1", ".url",
}
ARCHIVES = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at"}
# Words that push the reader to act now, in English, Spanish and Portuguese.
URGENCY = re.compile(
    r"\b(urgent|immediately|suspend\w*|verify|expir\w*|final notice|locked|"
    r"urgente|inmediat\w*|suspendid\w*|verific\w*|bloquead\w*|caduca\w*|"
    r"imediat\w*|expirando|bloqueio|regulariz\w*|infra[cç][aã]o)\b",
    re.IGNORECASE,
)
# Brands often impersonated. Matched in the display name; the sending domain is then checked.
BRANDS = {
    "microsoft": ("microsoft.com", "office.com", "outlook.com", "live.com"),
    "office 365": ("microsoft.com", "office.com"),
    "paypal": ("paypal.com",),
    "dhl": ("dhl.com", "dhl.de"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.es"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "visa": ("visa.com",),
    "bradesco": ("bradesco.com.br",),
    "santander": ("santander.com", "santander.co.uk", "santander.es", "santander.com.br"),
    "docusign": ("docusign.com", "docusign.net"),
    "hmrc": ("hmrc.gov.uk", "gov.uk"),
}


@dataclass
class Link:
    url: str
    shown_text: str = ""
    reasons: list[str] = field(default_factory=list)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    reasons: list[str] = field(default_factory=list)


@dataclass
class Report:
    subject: str
    from_display: str
    from_address: str
    from_domain: str
    return_path_domain: str
    reply_to_domains: list[str]
    sender_ip: str
    auth: dict[str, str]
    links: list[Link]
    attachments: list[Attachment]
    findings: list[tuple[str, int, str]]  # (code, weight, explanation)
    score: int
    verdict: str


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().strip(">").lower() if "@" in address else ""


def registrable(domain: str) -> str:
    """Last two labels, or three for common second-level suffixes (co.uk, com.br)."""
    labels = [p for p in domain.lower().strip(".").split(".") if p]
    if len(labels) >= 3 and labels[-2] in {"co", "com", "org", "gov", "ac", "net"}:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_fqdn(domain: str) -> bool:
    return bool(re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", domain))


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(Link(url=self._href.strip(), shown_text=" ".join("".join(self._text).split())))
            self._href = None


URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


def _bodies(msg: EmailMessage):
    for part in msg.walk():
        if part.get_content_maintype() == "multipart" or part.get_filename():
            continue
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                yield part.get_content_type(), part.get_content()
            except (LookupError, UnicodeDecodeError, AssertionError):
                payload = part.get_payload(decode=True) or b""
                yield part.get_content_type(), payload.decode("utf-8", "replace")


def _check_link(link: Link, from_domain: str) -> None:
    parts = urlsplit(link.url)
    host = (parts.hostname or "").lower()
    if not host:
        return
    try:
        ipaddress.ip_address(host)
        link.reasons.append("link points to a bare IP address")
    except ValueError:
        pass
    if any(ord(ch) > 127 for ch in link.url):
        link.reasons.append("non-ASCII characters in the URL (possible look-alike letters)")
    if host in SHORTENERS:
        link.reasons.append("URL shortener hides the destination")
    if parts.scheme == "http":
        link.reasons.append("plain HTTP")
    if "@" in parts.netloc:
        link.reasons.append("user-info in URL (text before @ is not the host)")
    shown = URL_RE.search(link.shown_text or "")
    if shown:
        shown_host = (urlsplit(shown.group(0)).hostname or "").lower()
        if shown_host and registrable(shown_host) != registrable(host):
            link.reasons.append(f"link text shows {shown_host} but goes to {host}")


def triage(raw: bytes) -> Report:
    msg = email.message_from_bytes(raw, policy=policy.default)
    findings: list[tuple[str, int, str]] = []

    display, from_addr = parseaddr(str(msg.get("From", "")))
    from_domain = domain_of(from_addr)
    rp_domain = domain_of(parseaddr(str(msg.get("Return-Path", "")))[1])
    reply_domains = sorted({domain_of(a) for _, a in getaddresses([str(v) for v in msg.get_all("Reply-To", [])]) if a})
    subject = str(msg.get("Subject", ""))

    auth_text = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    auth = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", auth_text, re.IGNORECASE)
        auth[mech] = m.group(1).lower() if m else "absent"
    ip = re.search(r"sender IP is ([0-9a-fA-F:.]+)", auth_text)
    sender_ip = ip.group(1) if ip else ""

    # Sender identity
    if not from_addr or "@" not in from_addr:
        findings.append(("from-missing", 2, "no usable From address"))
    if from_domain.endswith(".onmicrosoft.com"):
        findings.append(("onmicrosoft-sender", 2, f"sent from a default Microsoft 365 tenant domain ({from_domain}); free trial tenants are widely abused"))
    if from_domain and not is_fqdn(from_domain):
        findings.append(("from-not-fqdn", 3, f"From domain '{from_domain}' is not a valid internet domain"))
    if auth["dmarc"] in ("fail",):
        findings.append(("dmarc-fail", 3, "DMARC failed: the From domain did not authorise this message"))
    if auth["spf"] in ("fail", "softfail") and auth["dkim"] != "pass":
        findings.append(("spf-fail", 2, f"SPF {auth['spf']} and no passing DKIM signature"))
    if auth["spf"] in ("none", "temperror", "permerror", "absent") and auth["dkim"] != "pass" and auth["dmarc"] != "pass":
        findings.append(("no-authentication", 1, f"no passing SPF, DKIM or DMARC (SPF {auth['spf']})"))
    if auth["dkim"] == "fail" and auth["dmarc"] != "pass":
        findings.append(("dkim-fail", 1, "DKIM signature failed: the message was altered or not signed by that domain"))
    aligned = auth["dmarc"] == "pass"
    if rp_domain and from_domain and registrable(rp_domain) != registrable(from_domain) and not aligned:
        findings.append(("return-path-mismatch", 1, f"bounce address domain {rp_domain} differs from From domain {from_domain}"))
    for rd in reply_domains:
        if from_domain and registrable(rd) != registrable(from_domain):
            findings.append(("reply-to-mismatch", 2, f"replies go to {rd}, not to the sender's domain {from_domain}"))
    lowered = display.lower()
    for brand, domains in BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", lowered) and registrable(from_domain) not in domains:
            findings.append(("brand-impersonation", 3, f"display name says '{display}' but the address is {from_addr or 'missing'}"))
            break
    else:
        for brand, domains in BRANDS.items():
            if re.search(rf"\b{re.escape(brand)}\b", subject.lower()) and registrable(from_domain) not in domains:
                findings.append(("brand-in-subject", 2, f"subject names {brand} but the sender is {from_domain or 'missing'}"))
                break

    # Content
    links: list[Link] = []
    text_for_urgency = subject
    for ctype, body in _bodies(msg):
        text_for_urgency += " " + body[:5000]
        if ctype == "text/html":
            parser = _LinkParser()
            try:
                parser.feed(body)
            except Exception:  # malformed HTML is normal in phishing; keep what was parsed
                pass
            links.extend(parser.links)
        for url in URL_RE.findall(body):
            url = html.unescape(url)
            if not any(l.url == url for l in links):
                links.append(Link(url=url))
    seen: set[str] = set()
    links = [l for l in links if l.url.lower().startswith(("http://", "https://")) and not (l.url in seen or seen.add(l.url))]
    for link in links:
        _check_link(link, from_domain)
    if URGENCY.search(text_for_urgency):
        findings.append(("urgency", 1, "pressure to act now (urgency or account threat wording)"))
    # Plain HTTP alone is common in legitimate tracking links, so it is shown but not scored.
    risky_links = [l for l in links if any(r != "plain HTTP" for r in l.reasons)]
    if risky_links:
        findings.append(("risky-links", 2, f"{len(risky_links)} of {len(links)} links have warning signs"))

    attachments: list[Attachment] = []
    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        data = part.get_payload(decode=True) or b""
        att = Attachment(name, part.get_content_type(), len(data), hashlib.sha256(data).hexdigest())
        lower = name.lower()
        ext = "." + lower.rsplit(".", 1)[-1] if "." in lower else ""
        if ext in RISKY_EXTENSIONS:
            att.reasons.append(f"{ext} files can run code or open a phishing page locally")
        if ext in ARCHIVES:
            att.reasons.append("archive: contents not inspected")
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png)\.\w{2,4}$", lower):
            att.reasons.append("double extension")
        attachments.append(att)
    if any(a.reasons for a in attachments):
        findings.append(("risky-attachment", 3, "attachment type commonly used to deliver malware or phishing pages"))

    score = sum(weight for _, weight, _ in findings)
    if score >= 5:
        verdict = "malicious"
    elif score >= 2:
        verdict = "suspicious"
    else:
        verdict = "no indicators"
    return Report(subject, display, from_addr, from_domain, rp_domain, reply_domains, sender_ip, auth,
                  links, attachments, findings, score, verdict)


def render(report: Report) -> str:
    out = [
        f"Verdict: {report.verdict.upper()} (score {report.score})",
        f"Subject: {report.subject}",
        f"From: {report.from_display} <{report.from_address}>",
        f"Return-Path domain: {report.return_path_domain or '-'} · Reply-To: {', '.join(report.reply_to_domains) or '-'}",
        f"Auth: SPF {report.auth['spf']} · DKIM {report.auth['dkim']} · DMARC {report.auth['dmarc']} · sender IP {report.sender_ip or '-'}",
        "",
        "Why:",
    ]
    out += [f"  +{w} {text}" for _, w, text in report.findings] or ["  nothing found; the analyst still decides"]
    if report.links:
        out += ["", f"Links ({len(report.links)}, defanged):"]
        for l in report.links[:25]:
            out.append(f"  {defang(l.url)}" + (f"  <- {'; '.join(l.reasons)}" if l.reasons else ""))
    if report.attachments:
        out += ["", "Attachments (not opened):"]
        for a in report.attachments:
            out.append(f"  {a.filename} {a.content_type} {a.size} B sha256 {a.sha256}" + (f"  <- {'; '.join(a.reasons)}" if a.reasons else ""))
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("eml", type=argparse.FileType("rb"))
    parser.add_argument("--json", action="store_true", help="machine-readable output (links defanged)")
    args = parser.parse_args(argv)
    report = triage(args.eml.read())
    if args.json:
        data = asdict(report)
        for link in data["links"]:
            link["url"] = defang(link["url"])
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
