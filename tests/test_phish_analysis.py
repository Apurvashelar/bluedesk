"""Phish Agent analysis engine. Offline: no network, no vendor calls."""

import io
import os
import zipfile
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
from unittest import mock

import pytest

os.environ["BLUEDESK_OFFLINE"] = "1"

from bluedesk.phish import Phish  # noqa: E402
from bluedesk.skills.phish_analysis import (  # noqa: E402
    PhishReport,
    analyze,
    defang,
    format_report,
    looks_like_email,
    refang,
    unwrap_url,
)

FIX = Path(__file__).resolve().parent / "fixtures" / "phish"
M365 = FIX / "m365_credential_harvest.eml"
DOCUSIGN = FIX / "docusign_html_attachment.eml"
BEC = FIX / "ceo_giftcard_bec.eml"
NEWSLETTER = FIX / "clean_newsletter.eml"
LEGACY = Path(__file__).resolve().parent / "fixtures" / "verify-account.eml"
SB_URL = "https://testsafebrowsing.appspot.com/s/phishing.html"


def rules(report: PhishReport) -> set[str]:
    return {f.rule_id for f in report.findings}


# ------------------------------------------------------------------ fixtures / verdicts

def test_m365_credential_harvest_is_malicious():
    r = analyze(M365.read_bytes())
    assert r.input_kind == "eml"
    assert r.verdict == "malicious" and r.score >= 70
    assert "micros0ft-secure-login.com" in r.sender
    assert r.auth == {"spf": "softfail", "dkim": "none", "dmarc": "fail"}
    got = rules(r)
    for rule in ("AUTH_DMARC_FAIL", "HDR_REPLYTO_MISMATCH", "DOMAIN_LOOKALIKE", "DISPLAY_NAME_BRAND",
                 "URL_ANCHOR_MISMATCH", "LURE_CREDENTIAL", "URL_WRAPPER_DECODED"):
        assert rule in got, rule
    # SafeLinks wrapper decoded to the real target; the wrapper host is not kept.
    assert any(u.startswith("https://micros0ft-secure-login.com/owa/auth?user=") for u in r.urls)
    assert not any("safelinks" in u for u in r.urls)
    assert "micros0ft-secure-login.com" in r.domains
    assert r.lure["urgency"]["score"] > 0 and r.lure["credential"]["score"] > 0
    assert any(f.mitre for f in r.findings)


def test_docusign_html_attachment_is_malicious():
    r = analyze(DOCUSIGN.read_bytes())
    assert r.verdict == "malicious"
    assert r.auth["dmarc"] == "pass"  # attacker-owned domain passes auth; still malicious
    got = rules(r)
    for rule in ("ATT_HTML", "ATT_DOUBLE_EXT", "ATT_TYPE_MISMATCH", "FORM_PASSWORD",
                 "DISPLAY_NAME_BRAND", "DOMAIN_BRAND_TOKEN"):
        assert rule in got, rule
    (att,) = r.attachments
    assert att["name"] == "Q4_Vendor_Agreement.pdf.html"
    assert att["content_type"] == "application/pdf"
    assert att["risky"] is True and len(att["sha256"]) == 64 and att["size"] > 0
    assert "https://docusign-esign.example/collect.php" in r.urls
    assert any(f.mitre == "T1566.001" for f in r.findings)


def test_ceo_gift_card_bec_without_links_is_flagged():
    r = analyze(BEC.read_text())
    assert r.verdict in ("suspicious", "malicious") and r.score >= 35
    assert r.urls == []
    got = rules(r)
    assert {"DISPLAY_NAME_EXEC_FREEMAIL", "HDR_REPLYTO_MISMATCH", "LURE_BEC_PAYMENT"} <= got
    assert r.lure["financial"]["score"] > 0
    assert "gift cards" in r.lure["financial"]["phrases"]
    text = format_report(r)
    assert "Verify any payment or gift-card request" in text
    assert "Block sender domain gmail" not in text  # never block a whole free-mail domain


def test_clean_newsletter_is_clean():
    r = analyze(NEWSLETTER.read_bytes())
    assert r.verdict == "clean", [(f.rule_id, f.weight) for f in r.findings]
    assert r.score < 35
    assert not [f for f in r.findings if f.severity in ("critical", "high", "medium")]
    assert len(r.urls) >= 5
    assert "No action needed" in format_report(r)


def test_legacy_fixture_hits_local_ioc():
    r = analyze(LEGACY.read_text())
    assert r.verdict == "malicious"
    assert "LOCAL_IOC" in rules(r)
    assert "DOMAIN_LOOKALIKE" in rules(r)  # paypa1.com
    assert "http://testsafebrowsing.appspot.com/s/phishing.html" in r.urls


# ------------------------------------------------------------------ input kinds

def test_bytes_and_str_give_same_verdict():
    a = analyze(M365.read_bytes())
    b = analyze(M365.read_text())
    assert (a.verdict, a.score, a.urls) == (b.verdict, b.score, b.urls)


@pytest.mark.parametrize("junk", ["", "   \n\t", None, b"", b"\x00\x01\x02\xff" * 40, "!!!! ???", 12345])
def test_garbage_is_clean_and_never_raises(junk):
    r = analyze(junk)
    assert isinstance(r, PhishReport)
    if junk not in (12345,):
        assert r.verdict == "clean" and r.score == 0
        assert r.findings[0].rule_id == "NOTHING_TO_ANALYZE"
    assert format_report(r).startswith("**Phish Agent: CLEAN")


def test_malformed_email_never_raises():
    raw = "From: =?utf-8?q?broken\nReceived: ???\nContent-Type: multipart/mixed; boundary=\n\n--\n\x00garbage"
    r = analyze(raw)
    assert isinstance(r, PhishReport)
    format_report(r)


def test_single_url_known_bad():
    r = analyze(SB_URL)
    assert r.input_kind == "url"
    assert r.verdict == "malicious"
    assert r.urls == [SB_URL]


def test_defanged_url_is_refanged():
    r = analyze("hxxps://testsafebrowsing[.]appspot[.]com/s/phishing.html")
    assert r.input_kind == "url"
    assert r.urls == [SB_URL]
    assert r.verdict == "malicious"


def test_defanged_domains_in_text():
    r = analyze("IOC list from the SOC: evil-paypa1(dot)com and hxxp://203.0.113[.]9/login please check")
    assert r.input_kind == "text"
    assert "evil-paypa1.com" in r.domains
    assert "http://203.0.113.9/login" in r.urls
    assert {"URL_IP_HOST", "DOMAIN_LOOKALIKE"} <= rules(r)


def test_pasted_html():
    html = ('<html><body><p>Your mailbox is full. Login immediately or it will be deleted.</p>'
            '<a href="http://bit.ly/abc">https://www.paypal.com/signin</a>'
            '<form action="https://collect.example.xyz/p.php"><input type="password" name="pw"></form></body></html>')
    r = analyze(html)
    assert r.input_kind == "html"
    got = rules(r)
    assert {"URL_SHORTENER", "URL_ANCHOR_MISMATCH", "FORM_PASSWORD", "FORM_OFFDOMAIN", "URL_SUSPICIOUS_TLD"} <= got
    assert r.verdict in ("suspicious", "malicious")


def test_headers_plus_body_paste():
    raw = ("From: \"PayPal Service\" <service@paypal-security.example>\n"
           "Reply-To: claims@freemail-drop.example\n"
           "Subject: Your account has been suspended\n\n"
           "Unusual activity. Verify your account within 24 hours: https://paypal.account-check.example/verify\n")
    r = analyze(raw)
    assert r.input_kind == "headers+body"
    assert {"HDR_REPLYTO_MISMATCH", "DISPLAY_NAME_BRAND", "DOMAIN_BRAND_TOKEN", "DOMAIN_BRAND_SUBDOMAIN"} <= rules(r)
    assert r.verdict == "malicious"


def test_plain_text_without_indicators_is_clean():
    r = analyze("Hi team, lunch is at noon on Friday. Bring your laptop for the demo.")
    assert r.input_kind == "text"
    assert r.verdict == "clean"
    assert "NO_INDICATORS" in rules(r)


def test_forwarded_message_rfc822_analyzes_inner_mail():
    inner = M365.read_bytes()
    outer = EmailMessage()
    outer["From"] = "jordan@acme-corp.example"
    outer["To"] = "phish-report@acme-corp.example"
    outer["Subject"] = "Fwd: is this real?"
    outer["MIME-Version"] = "1.0"
    outer.set_content("Got this, looks off.")
    from email import message_from_bytes
    outer.add_attachment(message_from_bytes(inner))
    r = analyze(outer.as_bytes(policy=SMTP))
    assert "FORWARDED_REPORT" in rules(r)
    assert "micros0ft-secure-login.com" in r.sender
    assert r.subject.startswith("Action Required")
    assert r.verdict == "malicious"


def test_zip_with_executable_and_url_tricks():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("invoice.pdf.exe", b"MZ fake")
    msg = EmailMessage()
    msg["From"] = "billing@vendor.example"
    msg["Subject"] = "Invoice overdue"
    msg["MIME-Version"] = "1.0"
    msg.set_content("See attached. Also http://user@198.51.100.7/x and http://xn--pypal-4ve.com/login")
    msg.add_attachment(buf.getvalue(), maintype="application", subtype="zip", filename="invoice.zip")
    msg.add_attachment(b"MZ", maintype="application", subtype="octet-stream", filename="scan.pdf.exe")
    r = analyze(msg.as_bytes())
    got = rules(r)
    assert {"ATT_ARCHIVE_PAYLOAD", "ATT_EXECUTABLE", "ATT_DOUBLE_EXT", "URL_USERINFO", "URL_IP_HOST",
            "DOMAIN_PUNYCODE"} <= got
    assert r.verdict == "malicious"
    assert all(a["risky"] for a in r.attachments)


def test_unwrap_wrappers():
    assert unwrap_url("https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_path&d=x")[0] == \
        "https://evil.example/path"
    assert unwrap_url("https://urldefense.com/v3/__https://evil.example/a__;!!abc$")[0] == "https://evil.example/a"
    assert unwrap_url("https://www.google.com/url?q=https://evil.example/&sa=D")[0] == "https://evil.example/"


def test_refang_defang_round_trip():
    assert refang("hxxps://evil[.]example(dot)com[:]8080") == "https://evil.example.com:8080"
    assert defang("https://evil.example.com/a.b") == "hxxps://evil[.]example[.]com/a.b"


# ------------------------------------------------------------------ enrichment

def test_enrich_called_once_with_capped_deduped_iocs():
    calls = []

    def enrich(iocs):
        calls.append(list(iocs))
        return ["VirusTotal: 12/94 engines flag hxxps://micros0ft-secure-login[.]com"]

    r = analyze(M365.read_bytes(), enrich=enrich)
    assert len(calls) == 1
    iocs = calls[0]
    assert 0 < len(iocs) <= 10 and len(iocs) == len(set(iocs))
    assert "micros0ft-secure-login.com" in iocs
    assert r.enrichment == ["VirusTotal: 12/94 engines flag hxxps://micros0ft-secure-login[.]com"]
    text = format_report(r)
    assert "Threat intel enrichment" in text and "12/94 engines" in text
    assert "INTEL_HIT" in rules(r)


def test_enrich_cap_applies_to_many_iocs():
    body = " ".join(f"https://host{i}.example/p" for i in range(30))
    seen = []
    analyze(body, enrich=lambda iocs: seen.append(iocs) or [])
    assert len(seen) == 1 and len(seen[0]) == 10


def test_enrich_that_raises_is_contained():
    def boom(_iocs):
        raise RuntimeError("vendor down")

    r = analyze(M365.read_bytes(), enrich=boom)
    assert r.verdict == "malicious"
    assert r.enrichment == []
    assert "ENRICH_UNAVAILABLE" in rules(r)
    assert "Threat intel enrichment:" not in format_report(r)


def test_enrich_returning_junk_is_tolerated():
    r = analyze(SB_URL, enrich=lambda iocs: None)
    assert r.enrichment == []
    r = analyze(SB_URL, enrich=lambda iocs: ["ok", 3, None])
    assert r.enrichment == ["ok", "3"]


@pytest.mark.parametrize("path", [M365, DOCUSIGN, BEC, NEWSLETTER, LEGACY])
def test_no_vendor_claims_without_enrich(path):
    r = analyze(path.read_bytes())
    assert r.enrichment == []
    for detail in ("full", "short"):
        text = format_report(r, detail).lower()
        for vendor in ("virustotal", "urlscan", "abuseipdb", "threat intel enrichment"):
            assert vendor not in text


# ------------------------------------------------------------------ formatting

def test_format_full_sections_and_defanged_urls():
    text = format_report(analyze(M365.read_bytes()))
    assert text.startswith("**Phish Agent: MALICIOUS (")
    for section in ("Sender:", "Authentication", "What we found", "URLs (defanged)",
                    "Lure analysis", "lexicon-based NLP", "What to do now", "Checked by:",
                    "MITRE T1566.002", "Purge this message", "reset password"):
        assert section in text, section
    assert "https://" not in text and "http://" not in text
    assert "micros0ft-secure-login[.]com" in text
    assert len(text) <= 3500


def test_format_short_has_top_three():
    r = analyze(DOCUSIGN.read_bytes())
    text = format_report(r, "short")
    assert text.startswith("**Phish Agent: MALICIOUS")
    assert text.split("**What we found**")[1].split("**What to do now**")[0].count("\n- ") == 3
    assert "**Details**" not in text and len(text) <= 900
    assert "Attachment:" in format_report(r) and "RISKY" in format_report(r)


def test_format_stays_under_cap_for_huge_input():
    body = "\n".join(f"http://198.51.100.{i % 250}/{'a' * 300}?n={i}" for i in range(400))
    r = analyze(body)
    assert len(format_report(r)) <= 3500


# ------------------------------------------------------------------ looks_like_email

def test_looks_like_email():
    assert looks_like_email(M365.read_text())
    assert looks_like_email(BEC.read_text())
    assert looks_like_email("From: a@b.example\nSubject: hi\n\nbody")
    for text in ("check email", "scan repo", SB_URL, "intel debug@4.4.2", "", "From the desk of IT: hi",
                 "Subject: only one header\n\nbody"):
        assert not looks_like_email(text), text


# ------------------------------------------------------------------ Phish class

def test_phish_analyze_method():
    text = Phish().analyze(M365.read_bytes())
    assert text.startswith("**Phish Agent: MALICIOUS")
    short = Phish().analyze(M365.read_bytes(), detail="short")
    assert len(short) < len(text)


def test_poll_once_uses_engine():
    raw = M365.read_bytes()
    imap = mock.MagicMock()
    imap.search.return_value = ("OK", [b"1"])
    imap.fetch.return_value = ("OK", [(b"1", raw)])
    with mock.patch.dict(os.environ, {"GMAIL_ADDRESS": "desk@acme-corp.example", "GMAIL_APP_PASSWORD": "x"}), \
            mock.patch("bluedesk.phish.imaplib.IMAP4_SSL", return_value=imap), \
            mock.patch("bluedesk.phish._smtp_reply") as reply:
        replies = Phish().poll_once()
    assert len(replies) == 1 and replies[0].startswith("**Phish Agent: MALICIOUS")
    reply.assert_called_once()
    assert reply.call_args[0][2] == "desk@acme-corp.example"  # never the attacker Reply-To


# ------------------------------------------------------------------ robustness / false positives

def test_long_tokens_do_not_hang():
    import time
    for blob in ("x" * 200_000, '<html><img src="data:image/png;base64,' + "A" * 200_000 + '"></html>'):
        start = time.monotonic()
        analyze(blob)
        assert time.monotonic() - start < 3


@pytest.mark.parametrize("host", ["purchase-orders.example", "class-notes.example", "close.example",
                                  "chair.example", "stack.example", "adore.example", "apply.example",
                                  "pineapple.example", "amazing.example", "learning.example"])
def test_common_words_are_not_brand_lookalikes(host):
    r = analyze(f"https://{host}/")
    assert not {"DOMAIN_LOOKALIKE", "DOMAIN_BRAND_TOKEN"} & rules(r), host
    assert r.verdict == "clean"


def test_anchor_display_text_is_not_a_url_to_block():
    r = analyze(M365.read_bytes())
    assert "https://login.microsoftonline.com/" not in r.urls
    assert "login.microsoftonline.com" not in r.domains
    assert "URL_ANCHOR_MISMATCH" in rules(r)


def test_chat_prefix_before_headers_keeps_sender():
    r = analyze("check this email\n" + BEC.read_text())
    assert "dana.whitfield.office@gmail.com" in r.sender
    assert "HDR_REPLYTO_MISMATCH" in rules(r)


def test_risky_attachment_hash_is_sent_to_enrich_first():
    seen = []
    r = analyze(DOCUSIGN.read_bytes(), enrich=lambda iocs: seen.append(iocs) or [])
    assert seen[0][0] == r.attachments[0]["sha256"]
