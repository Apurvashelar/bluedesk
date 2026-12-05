"""Phish Agent advanced rules (Sublime-inspired), eml_analyzer-style details, SOC playbooks. Offline."""

import os
from pathlib import Path

import pytest

os.environ["BLUEDESK_OFFLINE"] = "1"

from bluedesk.skills.phish_analysis import analyze, format_report  # noqa: E402
from bluedesk.skills.phish_rules import entropy, received_summary  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "phish"
ADV = FIX / "advanced"


def rules(r):
    return {f.rule_id for f in r.findings}


def eml(subject="Hello", frm='"Pat Doe" <pat@partner.example>', body="Hi there.", extra="", ctype="text/plain"):
    return (
        "Received: from mx.partner.example (mx.partner.example [198.51.100.7]) by mx.acme-corp.example\n"
        "Authentication-Results: mx.acme-corp.example; spf=pass; dkim=pass; dmarc=pass\n"
        f"From: {frm}\nTo: sam@acme-corp.example\nSubject: {subject}\n"
        "Message-ID: <abc123@partner.example>\nMIME-Version: 1.0\n"
        f"{extra}Content-Type: {ctype}; charset=utf-8\n\n{body}\n"
    )


# ------------------------------------------------------------------ demo fixtures unchanged

@pytest.mark.parametrize("name,verdict,low", [
    ("m365_credential_harvest.eml", "malicious", 100),
    ("docusign_html_attachment.eml", "malicious", 100),
    ("ceo_giftcard_bec.eml", "malicious", 70),
])
def test_demo_fixtures_keep_verdict(name, verdict, low):
    r = analyze((FIX / name).read_bytes())
    assert r.verdict == verdict and r.score >= low


def test_clean_newsletter_stays_clean_zero():
    r = analyze((FIX / "clean_newsletter.eml").read_bytes())
    assert (r.verdict, r.score, r.classification) == ("clean", 0, "Legitimate")
    assert r.mitre == []
    text = format_report(r)
    assert "Classification: Legitimate" in text and "No action needed" in text


# ------------------------------------------------------------------ new fixtures

def test_callback_invoice():
    r = analyze((ADV / "callback_invoice.eml").read_bytes())
    assert r.verdict == "malicious" and "CALLBACK_PHISH" in rules(r)
    assert r.classification == "Callback phishing"
    assert r.mitre[0] == "T1566.004"
    assert r.extra["callback_numbers"] == ["+1 (888) 555-0142"]
    text = format_report(r)
    assert "Do not call the number" in text and "callback-phishing email" in text
    assert "Callback number(s), do not call" in text
    assert len(text) <= 3500


def test_payroll_change_bec():
    r = analyze((ADV / "payroll_change_bec.eml").read_bytes())
    assert r.verdict == "malicious"
    assert {"PAYROLL_FRAUD", "BANK_DETAIL_CHANGE"} <= rules(r)
    assert r.classification == "BEC (payroll diversion)"
    assert "T1656" in r.mitre
    text = format_report(r)
    assert "Do not change any payroll or bank details" in text and "number you already have on file" in text
    assert "Block sender domain outlook" not in text


def test_payroll_without_reply_to_is_still_flagged():
    body = "Hi, I changed banks and need to update my direct deposit before the next payroll. Thanks"
    r = analyze(eml("Direct deposit", '"Jordan Lee" <jordan.lee.acme@outlook.com>', body))
    assert "PAYROLL_FRAUD" in rules(r) and r.verdict in ("suspicious", "malicious")


def test_html_smuggling_attachment():
    r = analyze((ADV / "html_smuggling_attachment.eml").read_bytes())
    assert r.verdict == "malicious" and r.score == 100
    assert {"HTML_SMUGGLING_ATOB", "HTML_SMUGGLING_DOWNLOAD", "ATT_HTML"} <= rules(r)
    assert r.classification == "Malware delivery"
    assert {"T1566.001", "T1027.006"} <= set(r.mitre)
    att = r.attachments[0]
    text = format_report(r)
    assert att["sha256"] in text  # full SHA-256 in Details
    assert "Hunt by SHA-256" in text and "Quarantine the message" in text


def test_fake_voicemail_on_free_host():
    r = analyze((ADV / "fake_voicemail.eml").read_bytes())
    assert r.verdict == "malicious"
    assert {"FAKE_VOICEMAIL", "FREE_HOST_CRED", "LURE_CREDENTIAL"} <= rules(r)
    assert r.classification == "Credential phishing"
    text = format_report(r)
    assert "reset password" in text and "sign-in logs" in text
    assert "https://" not in text and "http://" not in text


@pytest.mark.parametrize("name", ["callback_invoice.eml", "payroll_change_bec.eml",
                                  "html_smuggling_attachment.eml", "fake_voicemail.eml"])
def test_new_fixtures_have_structure(name):
    r = analyze((ADV / name).read_bytes())
    assert r.hops == 1 and r.origin_ip
    text = format_report(r)
    for section in ("**What we found**", "**What to do now**", "**Details**", "Classification:", "MITRE ATT&CK:",
                    "Delivery path: 1 Received hop", "originating IP"):
        assert section in text, section
    assert len(text) <= 3500
    short = format_report(r, "short")
    assert "**Details**" not in short and len(short) < len(text)


# ------------------------------------------------------------------ individual rules

def test_google_open_redirect():
    r = analyze(eml("Invoice", body="View: https://www.google.com/url?hl=en&q=https://evil-pay.example/login"))
    assert "OPEN_REDIRECT" in rules(r)
    assert "https://evil-pay.example/login" in r.urls
    text = format_report(r)
    assert "https://" not in text and "http://" not in text


def test_facebook_open_redirect_adds_target():
    r = analyze(eml(body="Go https://l.facebook.com/l.php?u=https%3A%2F%2Fevil-site.example%2Fa&h=x"))
    assert "OPEN_REDIRECT" in rules(r)
    assert "evil-site.example" in r.domains


def test_ipfs_link():
    r = analyze(eml(body="Open https://cloudflare-ipfs.com/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"))
    assert "LINK_IPFS" in rules(r)


def test_free_host_without_lure_is_low_weight():
    r = analyze(eml(body="Our team site moved to https://acme-team.pages.dev/ see you there."))
    assert "FREE_HOST_LINK" in rules(r) and "FREE_HOST_CRED" not in rules(r)
    assert r.verdict == "clean"


def test_zero_width_stuffing_in_subject():
    subject = "Pay​ment​ ​​​due​​​​​​"
    r = analyze(eml(subject, body="See https://pay.example/x"))
    assert "ZERO_WIDTH_STUFFING" in rules(r)


def test_unicode_confusable_display_name():
    r = analyze(eml(frm='"PаyPal Support" <help@support-desk.example>', body="hello"))
    assert "UNICODE_CONFUSABLE" in rules(r)


def test_fake_thread_without_thread_headers():
    body = "Per our call, please process the wire transfer for the outstanding balance today. It is urgent."
    r = analyze(eml("RE: Outstanding invoice", '"Pat Doe" <pat.doe.ap@gmail.com>', body))
    assert "FAKE_THREAD" in rules(r)


def test_real_reply_is_not_fake_thread():
    body = "Thanks, see you Monday."
    r = analyze(eml("RE: lunch", body=body, extra="In-Reply-To: <x@acme-corp.example>\nReferences: <x@acme-corp.example>\n"))
    assert "FAKE_THREAD" not in rules(r) and r.verdict == "clean"


def test_reply_chain_sender_mismatch():
    body = ("Please send the updated invoice today, it is urgent.\n\n"
            "From: Lee Wong <lee.wong@vendor-real.example>\nSent: Monday\nSubject: invoice\n\nOld text")
    r = analyze(eml("RE: invoice", '"Lee Wong" <lee.wong.vendor@gmail.com>', body))
    assert "REPLY_CHAIN_MISMATCH" in rules(r)


def test_qr_lure_with_image_only_body():
    html = '<html><body><img src="cid:qr1"><p>Scan the QR code to keep MFA</p></body></html>'
    r = analyze(eml("MFA re-enrollment", body=html, ctype="text/html"))
    assert {"QR_LURE", "IMAGE_ONLY_BODY"} <= rules(r)


def test_vip_urgent_request():
    body = "I need you to handle a payment for a vendor right away. Wire transfer details to follow. Urgent."
    r = analyze(eml("Request", '"Sam Ortiz CFO" <sam.ortiz.cfo@gmail.com>', body))
    assert "VIP_IMPERSONATION_URGENT" in rules(r)
    assert r.classification == "BEC"


def test_phone_in_normal_mail_with_links_is_not_callback():
    r = analyze((FIX / "clean_newsletter.eml").read_bytes())
    assert "CALLBACK_PHISH" not in rules(r)
    r = analyze("Call me at 415-555-0100 about lunch.")
    assert "CALLBACK_PHISH" not in rules(r) and r.verdict == "clean"


def test_received_summary_picks_first_public_ip():
    received = [
        "from mx2.acme.example (mx2 [10.0.0.5]) by mx.acme.example",
        "from relay.bad.example (relay [45.33.32.156]) by mx2.acme.example",
        "from client (localhost [127.0.0.1]) by relay.bad.example",
    ]
    assert received_summary(received) == (3, "45.33.32.156")
    assert received_summary([], "8.8.8.8") == (0, "8.8.8.8")
    assert received_summary(["from x ([192.168.1.2])"]) == (1, "")


def test_entropy():
    assert entropy(b"") == 0.0
    assert entropy(bytes(range(256))) == pytest.approx(8.0)
