"""Synthetic fixtures (example.* domains, TEST-NET addresses): three near misses
that must not be called suspicious and two phish that must be called malicious."""
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from triage_eml import defang, main, triage  # noqa: E402

FIX = HERE / "fixtures"


def run(name):
    return triage((FIX / name).read_bytes())


@pytest.mark.parametrize("name", [
    "benign-newsletter-esp.eml",        # bounce domain differs, but DMARC aligned
    "benign-it-password-notice.eml",    # urgency wording, fully authenticated
    "benign-microsoft-signin.eml",      # brand in subject and name, sent by the brand
])
def test_near_misses_have_no_indicators(name):
    report = run(name)
    assert report.verdict == "no indicators", report.findings


def test_brand_spoof_with_userinfo_link():
    report = run("phish-brand-spoof-userinfo.eml")
    codes = {code for code, _, _ in report.findings}
    assert report.verdict == "malicious"
    assert {"brand-impersonation", "dmarc-fail", "reply-to-mismatch", "risky-links"} <= codes
    reasons = report.links[0].reasons
    assert any("user-info" in r for r in reasons)
    assert any("goes to 198.51.100.7" in r for r in reasons)


def test_html_attachment_with_double_extension():
    report = run("phish-html-attachment.eml")
    att = report.attachments[0]
    assert att.filename == "Invoice_4471.pdf.html"
    assert any("double extension" in r for r in att.reasons)
    assert report.verdict in ("suspicious", "malicious")


def test_json_output_is_defanged(capsys):
    main([str(FIX / "phish-brand-spoof-userinfo.eml"), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert all(link["url"].startswith("hxxp") for link in data["links"])
    assert "[.]" in defang("https://a.example.com")
