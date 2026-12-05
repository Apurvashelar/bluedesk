"""Phish Agent advanced detections, classification, and MITRE ATT&CK mapping.

Detection ideas ported from Sublime Security open detection rules
(https://github.com/sublime-security/sublime-rules, MIT License, Copyright (c) 2025 Sublime Security).
Upstream rules are written in MQL and lean on NLU classifiers, sender profiles, OCR and org
lists ($org_vips, $org_domains) that do not exist offline. Each function below keeps the upstream
rule name and id in a comment and re-implements the parts that can be checked from the message
alone (regexes and keyword lists are copied where upstream has them). Anything that needed NLU is
replaced by the lexicon scores computed in ``phish_analysis._lure``.

Structure fields (Received hop count, originating IP, full SHA-256 list, all URLs) follow
ninoseki/eml_analyzer (MIT, https://github.com/ninoseki/eml_analyzer).
"""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
import urllib.parse
from collections import Counter

# Free hosting / file sharing / form builders often abused for credential pages.
# Inspired by Sublime lists $free_subdomain_hosts and $free_file_hosts.
FREE_SUBDOMAIN_HOSTS = (
    "firebaseapp.com", "web.app", "pages.dev", "workers.dev", "r2.dev", "netlify.app", "vercel.app",
    "glitch.me", "herokuapp.com", "onrender.com", "repl.co", "replit.app", "000webhostapp.com",
    "weebly.com", "wixsite.com", "webflow.io", "blogspot.com", "azurewebsites.net", "web.core.windows.net",
    "github.io", "gitbook.io", "notion.site", "square.site", "godaddysites.com", "mystrikingly.com",
    "framer.app", "carrd.co", "surge.sh", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
)
FREE_FILE_HOSTS = (
    "firebasestorage.googleapis.com", "storage.googleapis.com", "docs.google.com", "drive.google.com",
    "sites.google.com", "forms.gle", "forms.office.com", "1drv.ms", "dropboxusercontent.com",
    "we.tl", "wetransfer.com", "sendspace.com", "mediafire.com", "files.fm", "filetransfer.io",
    "jotform.com", "typeform.com", "canva.site", "padlet.com", "dweb.link", "w3s.link",
    "cloudflare-ipfs.com", "nftstorage.link", "fleek.co",
)
_VIP_RE = re.compile(
    r"\b(ceo|cfo|coo|cto|ciso|president|chairman|chairwoman|founder|co-founder|chief|"
    r"managing director|director|vp|vice president|managing partner|owner)\b", re.I)
_REPLY_SUBJ_RE = re.compile(r"^\s*(?:(?:re|fw|fwd|aw|sv|wg|tr)\s*(?:\[\d+\])?\s*:\s*)+", re.I)
# Phone number with separators (bare digit runs such as MIME boundaries never match).
_PHONE_RE = re.compile(
    r"(?<![\w$])(?:\+?1[\s.\-]{0,2})?\(?[2-9]\d{2}\)?[\s.\-⋅]{1,3}\d{3}[\s.\-⋅]{1,3}\d{4}(?![\w])")
_ZERO_WIDTH_RE = re.compile("[​-‏­﻿⁠]")

# Sublime "Callback phishing solicitation in message body" (10a3a446-c70f-5843-a4e4-4d815d33fcb1).
_CALLBACK_BRANDS = re.compile(
    r"(p.{0,3}a.{0,3}y.{0,3}p.{0,3}a.{0,3}l|ma?c.?fee|n[o0]rt[o0]n|geek.{0,5}squad|ebay|symantec|best buy|"
    r"lifel[o0]c|secure anywhere|starz|utilities premium|pc security|at&t)", re.I)
_CALLBACK_TERMS = (
    "purchase", "payment", "transaction", "subscription", "antivirus", "order", "support", "help line",
    "receipt", "invoice", "call", "cancel", "renew", "refund", "+1", "amount", "charged", "crypto",
    "wallet address",
)
_CALLBACK_REGEXES = (re.compile(r"(?:reach|contact) us at", re.I), re.compile(r"\$\d{3}\.\d{2}\b"))

# Sublime "Employee impersonation: Payroll fraud" (2beb7d85-dfe3-5ecc-9b2a-d7416a3ef992), regex copied.
_PAYROLL_BODY = re.compile(
    r"(?:p[aá]y\s?(?:ro[lI]{2}|check|date|day)|direct deposit|(?:acct|account) rephrase|paid.{0,50}problems|"
    r"\bACH\b|\bd\.?d\.?\b|gehalt|salario|salary|employee self[-\s]?service|\bESS\b.{0,30}(?:portal|access|"
    r"log[-\s]?in)|access.{0,30}(?:HR|employee).{0,30}portal)", re.I)
_PAYROLL_SUBJ = re.compile(
    r"(?:pay\s?(?:roll|check|date|day)|direct deposit|(?:acct|account) rephrase|paid.{0,50}problems|\bACH\b|"
    r"\bd\.?d\.?\b|gehalt|salario|salary|employee self[-\s]?service|\bESS\b.{0,15}portal)", re.I)
_BANK_CHANGE = re.compile(
    r"\b(?:change|changed|update|updated|new|switch(?:ed)?)\b.{0,60}\b(?:bank(?:ing)?\s+(?:details|"
    r"information|info|account)|account details|remittance (?:details|information)|wire instructions|"
    r"payment (?:details|instructions)|direct deposit)", re.I | re.S)

# Sublime "Fake voicemail notification (untrusted sender)" (74ba7787-e543-5ce8-b6eb-e1ecdb8f1d67).
# [[:punct:]] is rewritten as [^\w\s] for Python's re.
_P = r"[^\w\s]"
_VOICEMAIL_RES = [re.compile(p, re.I) for p in (
    r"(?:v[nm](\b|" + _P + r")?|\bv[o0][il1]ce(?:mail|message)?|audi[o0]|incoming|missed(?:\sa\s)?|left( a)?|"
    r"wireless)(?:\w+(\s\w+)?|" + _P + r"+|\s+){0,3}(?:mail|message|msg|recording|received|notif|support|"
    r"ca[li1][li1]\d*\b|ca[il1][il1](?:er)?|log|transcript(?:ion)?)\b",
    r"v" + _P + r"(?:mail|message|msg|recording|received|notif|support|ca[li1][li1]\d*\b|ca[il1][il1](?:er)?|"
    r"log|transcript(?:ion)?\b)",
    r"ca[li1][li1](?:er)?(?:\w+(\s\w+)?|" + _P + r"+|\s+){0,3}(?:v[nm](\b|" + _P + r")?|\bv[o0][il1]ce(?:mail|"
    r"message)?|audi[o0]|missed(?:\sa\s)?|left( a)?)",
    r"(?:open mp3|audi[o0] note|\.wav|left a vm|unanswered.*ca[li1][li1]|incoming.vm|left msg|wireless "
    r"ca[li1][li1]er|VM Service|v[o0][il1]ce message|missed.ca[li1][li1](?:e[rd])?|missed.{0,10} VM|new "
    r"v[o0][il1]cemail from|message received|incoming transmission|voice note)",
    r"\d+\s+new.*v[o0][il1]ce(?:mail|message|m[\*]+)?",
)]
# Sublime "Brand impersonation: Fake Fax" (2a96b90a-64bf-52ad-b4e4-6f1e8c1dcba6), keyword core only.
_FAX_RE = re.compile(r"\b(?:e-?fax|fax(?:ed)? (?:message|document|received|delivery)|new fax|incoming fax|"
                     r"fax from|received (?:a|1) (?:new )?fax)\b", re.I)
_SHARED_DOC_RE = re.compile(
    r"\b(?:shared (?:a|an|the) (?:file|document|folder|spreadsheet)|has shared|sent you (?:a|an) "
    r"(?:document|file|secure)|shared with you|(?:document|file) (?:has been |was )?shared|pending "
    r"document|secure document|view (?:the )?(?:shared )?document|open (?:the )?shared)\b", re.I)
# Sublime "Link: QR Code with suspicious language (untrusted sender)" (25a84d1c-9578-53e3-98a7-ca9b43abb28b).
_QR_RE = re.compile(r"\b(?:scan (?:the|this|below)?\s*(?:qr|code|barcode)|qr[- ]?code|use your (?:phone|mobile)"
                    r"(?:'s)? camera|scan (?:it )?with your (?:phone|mobile|smartphone))\b", re.I)
# Sublime HTML smuggling family (attachment_html_smuggling_atob 03fcac11-ffc9-5a9c-9e1e-c866e683b48e,
# attachment_html_smuggling_auto_file_download abf724f5-d59e-546c-aec2-3f1bc0e2f14b).
_ATOB_PATTERNS = (
    (r"document.{0,10}write.{0,10}atob", "document.write(atob(...))"),
    (r"=.?atob.*;", "x = atob(...)"),
    (r"atob.atob", "atob(atob(...))"),
    (r"\{src: atob", "{src: atob(...)}"),
    (r"eval.atob", "eval(atob(...))"),
    (r"atob\(.0x", "atob(_0x...)"),
    (r"'at'\+'ob'", "'at'+'ob' string split"),
    (r"ato\\u0062", "escaped atob name"),
    (r"document.*insertAdjacentHTML.*atob", "insertAdjacentHTML(atob(...))"),
)
_ATOB_RES = [re.compile(p, re.I | re.S) for p, _label in _ATOB_PATTERNS]
_ATOB_LABELS = [label for _p, label in _ATOB_PATTERNS]
_BLOB_RE = re.compile(r"new\s+Blob\s*\(|msSaveOrOpenBlob|msSaveBlob|createObjectURL", re.I)
_DOWNLOAD_RE = re.compile(r"\.download\s*=|\bdownload\s*=\s*['\"]|msSaveOrOpenBlob|msSaveBlob|\.click\s*\(", re.I)
_DATA_PAYLOAD_RE = re.compile(r"data:application/(?:octet-stream|zip|x-zip|x-iso|x-msdownload|vnd)[^;,]*;base64", re.I)

MITRE_NAMES = {
    "T1566": "Phishing",
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "T1566.003": "Spearphishing via Service",
    "T1566.004": "Spearphishing Voice",
    "T1598": "Phishing for Information",
    "T1598.003": "Phishing for Information: Spearphishing Link",
    "T1598.004": "Phishing for Information: Spearphishing Voice",
    "T1656": "Impersonation",
    "T1583.001": "Acquire Domains",
    "T1583.006": "Web Services",
    "T1056.003": "Web Portal Capture",
    "T1027.006": "HTML Smuggling",
    "T1036": "Masquerading",
    "T1204.002": "Malicious File",
}

BEC_RULES = {"LURE_BEC_PAYMENT", "DISPLAY_NAME_EXEC_FREEMAIL", "PAYROLL_FRAUD", "BANK_DETAIL_CHANGE",
             "VIP_IMPERSONATION_URGENT"}
CALLBACK_RULES = {"CALLBACK_PHISH"}
MALWARE_RULES = {"ATT_EXECUTABLE", "ATT_MACRO", "ATT_ARCHIVE_PAYLOAD", "HTML_SMUGGLING_DOWNLOAD"}
CRED_RULES = {"LURE_CREDENTIAL", "FORM_PASSWORD", "FORM_OFFDOMAIN", "DOMAIN_LOOKALIKE", "LOCAL_IOC", "ATT_HTML",
              "HTML_SMUGGLING_ATOB", "FAKE_VOICEMAIL", "FAKE_FAX", "FAKE_SHARED_DOC", "FREE_HOST_CRED",
              "LINK_IPFS", "QR_LURE", "DISPLAY_NAME_BRAND", "URL_ANCHOR_MISMATCH", "OPEN_REDIRECT",
              "DOMAIN_BRAND_TOKEN", "DOMAIN_BRAND_SUBDOMAIN", "DOMAIN_PUNYCODE", "INTEL_HIT"}
SPAM_RULES = {"LURE_REWARD", "LURE_PRESSURE", "URL_SHORTENER", "URL_SUSPICIOUS_TLD", "URL_OBFUSCATED",
              "AUTH_SPF_SOFTFAIL", "AUTH_DKIM_NONE", "HDR_RETURNPATH_MISMATCH"}


# --------------------------------------------------------------------------- helpers

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _host_matches(host: str, suffixes) -> str:
    for suffix in suffixes:
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return ""


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    if ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in
                               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")):
        return False
    return not (ip.version == 6 and (ip.is_private or ip.is_site_local))


def received_summary(received: list[str], x_originating_ip: str = "") -> tuple[int, str]:
    """eml_analyzer-style: hop count and the first public IP (bottom-most Received hop)."""
    hops = len(received)
    candidates = []
    if x_originating_ip:
        candidates.append(x_originating_ip.strip(" []"))
    for value in reversed(received):
        candidates += re.findall(r"\[(?:IPv6:)?([0-9a-fA-F:.]{3,45})\]", value)
        candidates += re.findall(r"\((?:[^()]*?\s)?(\d{1,3}(?:\.\d{1,3}){3})\)", value)
    for ip in candidates:
        if _is_public_ip(ip):
            return hops, ip
    return hops, ""


def _scripts(word: str) -> set[str]:
    out = set()
    for ch in word:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return out


def is_reply_subject(subject: str) -> bool:
    return bool(_REPLY_SUBJ_RE.match(subject or ""))


# --------------------------------------------------------------------------- attachment rules

def check_attachment(name: str, ext: str, data: bytes, ctx) -> bool:
    """HTML smuggling checks on HTML-like attachments. Returns True if anything fired."""
    from bluedesk.skills.phish_analysis import _to_text

    body = _to_text(data)
    hit = False
    ent = entropy(data)
    atob = next((label for rx, label in zip(_ATOB_RES, _ATOB_LABELS) if rx.search(body[:500_000])), "")
    blob = _BLOB_RE.search(body)
    download = _DOWNLOAD_RE.search(body)
    payload = _DATA_PAYLOAD_RE.search(body)
    if atob:
        # Sublime "Attachment: HTML smuggling with atob and high entropy" (03fcac11-ffc9-5a9c-9e1e-c866e683b48e)
        ctx.add("HTML_SMUGGLING_ATOB", "critical", "HTML smuggling: attachment decodes hidden content with atob",
                f"{name} runs {atob} (entropy {ent:.1f} bits/byte)", "T1027.006", 30)
        hit = True
    if (blob and download) or payload:
        # Sublime "Attachment: HTML smuggling with auto-downloaded file" (abf724f5-d59e-546c-aec2-3f1bc0e2f14b)
        what = ", ".join(sorted({m.group(0).strip("( =") for m in (blob, download, payload) if m}))[:120]
        ctx.add("HTML_SMUGGLING_DOWNLOAD", "critical", "HTML smuggling: attachment builds and drops a file",
                f"{name}: {what}", "T1027.006", 40)
        hit = True
    return hit


# --------------------------------------------------------------------------- redirects

_OPEN_REDIRECTS = (
    # (host suffix, path prefix, query keys) -- inspired by Sublime open_redirect_* rules.
    ("l.facebook.com", "/l.php", ("u",)),
    ("lm.facebook.com", "/l.php", ("u",)),
    ("l.instagram.com", "/", ("u",)),
    ("youtube.com", "/redirect", ("q",)),
    ("bing.com", "/ck/a", ("u",)),
    ("doubleclick.net", "/", ("adurl", "ds_dest_url")),
    ("adnxs.com", "/", ("clickenc", "redir")),
    ("t.umblr.com", "/redirect", ("z",)),
    ("linkedin.com", "/redir", ("url",)),
    ("google.com", "/amp/s/", ()),
)


def expand_redirects(ctx) -> None:
    """Flag open redirects and add the real destination to the URL list (runs before URL checks)."""
    from bluedesk.skills.phish_analysis import _host, defang

    for src, target in list(getattr(ctx, "redirects", [])):
        # Sublime "Open Redirect: Google domain with /url path and suspicious indicators"
        # (fc5adf74-6a39-5285-9737-3539a0542313): the wrapper is decoded in add_url.
        ctx.add("OPEN_REDIRECT", "medium", "Open redirect hides the real destination",
                f"{defang(_host(src))}/url -> {defang(_host(target))}", "T1566.002", 15)
    for url in list(ctx.urls):
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower()
        query = urllib.parse.parse_qs(parsed.query)
        for suffix, path, keys in _OPEN_REDIRECTS:
            if not (host == suffix or host.endswith("." + suffix)) or not parsed.path.startswith(path):
                continue
            target = next((query[k][0] for k in keys if query.get(k)), "")
            if not target and path == "/amp/s/":
                target = "https://" + parsed.path[len(path):]
            if target.startswith(("http://", "https://")):
                ctx.add("OPEN_REDIRECT", "medium", "Open redirect hides the real destination",
                        f"{defang(host)}{path} -> {defang(_host(target))}", "T1566.002", 15)
                ctx.add_url(target)
            break


# --------------------------------------------------------------------------- message rules

def apply(ctx, report, lure: dict) -> None:
    """Run the Sublime-inspired message rules. Never raises."""
    try:
        _apply(ctx, report, lure)
    except Exception:  # pragma: no cover - defensive: the agent must always answer
        pass


def _apply(ctx, report, lure: dict) -> None:
    from bluedesk.skills.phish_analysis import _ALL_BRAND_DOMAINS, _FREEMAIL, _SUSPICIOUS_TLDS, _host, defang, registrable

    meta = getattr(ctx, "meta", {}) or {}
    s = {k: v.get("score", 0) for k, v in (lure or {}).items()}
    subject = report.subject or ""
    display = meta.get("display", "")
    from_dom = meta.get("from_dom", "")
    reply_dom = meta.get("reply_dom", "")
    body = " \n".join(ctx.texts)
    flat = " ".join(body.split())
    links = [u for u in ctx.urls if u.lower().startswith(("http://", "https://"))]
    is_email = report.input_kind in ("eml", "headers+body")
    freemail = from_dom in _FREEMAIL
    reply_mismatch = bool(reply_dom and from_dom and registrable(reply_dom) != registrable(from_dom))
    untrusted = freemail or reply_mismatch or (from_dom.rsplit(".", 1)[-1] in _SUSPICIOUS_TLDS if from_dom else False) \
        or (report.auth or {}).get("dmarc") in ("fail", "permerror")
    has_thread_headers = bool(meta.get("in_reply_to")) and bool(meta.get("references"))
    full_eml = report.input_kind == "eml" or bool(meta.get("message_id") or meta.get("received"))

    # -- Callback phishing / TOAD
    phones = [m.group(0).strip() for m in _PHONE_RE.finditer(flat)]
    if phones and not ctx.attachments and not links and len(flat) < 1750:
        low = flat.lower()
        terms = [t for t in _CALLBACK_TERMS if t in low] + [rx.pattern for rx in _CALLBACK_REGEXES if rx.search(flat)]
        brand = _CALLBACK_BRANDS.search(flat)
        # Pasted plain text has no headers to distrust, so it needs a brand or a stronger lure.
        if len(terms) >= 3 and (brand or untrusted or (not is_email and len(terms) >= 5)):
            strong = bool(brand) and (untrusted or not is_email)
            report.extra["callback_numbers"] = list(dict.fromkeys(phones))[:3]
            ctx.add("CALLBACK_PHISH", "critical" if strong else "high",
                    "Callback phishing: invoice or subscription lure with a phone number and no links",
                    f"call {phones[0]}" + (f", brand '{brand.group(0)}'" if brand else "")
                    + f"; terms: {', '.join(terms[:4])}", "T1566.004", 60 if strong else 40)

    # -- Payroll diversion (BEC)
    if (is_email and " " in display.strip() and not ctx.attachments and len(links) < 10 and len(flat) < 800
            and (freemail or reply_mismatch)
            and (_PAYROLL_BODY.search(flat) or _PAYROLL_SUBJ.search(subject))
            and not (has_thread_headers and is_reply_subject(subject))):
        m = _PAYROLL_BODY.search(flat) or _PAYROLL_SUBJ.search(subject)
        ctx.add("PAYROLL_FRAUD", "high", "Employee impersonation: payroll or direct-deposit change request",
                f'"{display}" via {defang(from_dom)} asks about "{m.group(0)}"', "T1656", 35)

    # -- Bank-detail change (vendor or employee BEC)
    m = _BANK_CHANGE.search(flat[:5000]) if flat else None
    if m and is_email and (untrusted or s.get("urgency", 0) >= 2 or s.get("secrecy", 0) >= 2):
        ctx.add("BANK_DETAIL_CHANGE", "high", "Request to change bank or payment details",
                " ".join(m.group(0).split())[:120], "T1656", 25)

    # -- VIP impersonation with urgency (BEC)
    vip = _VIP_RE.search(display)
    request = s.get("financial", 0) >= 2 or s.get("secrecy", 0) >= 3 or re.search(
        r"\b(?:need you to|can you|could you|please (?:send|buy|process|wire|pay|handle))\b", flat, re.I)
    if vip and untrusted and s.get("urgency", 0) >= 2 and request:
        ctx.add("VIP_IMPERSONATION_URGENT", "high", "Executive impersonation with an urgent request",
                f'"{display}" ({vip.group(0)}) from {defang(from_dom)}', "T1656", 15)

    # -- Fake voicemail / fax / shared document notifications
    lure_target = bool(links) or bool(ctx.attachments)
    trusted_brand_sender = registrable(from_dom) in _ALL_BRAND_DOMAINS and not untrusted if from_dom else False
    if lure_target and not trusted_brand_sender:
        fields = [subject, display]
        vm = next((m for f in fields for rx in _VOICEMAIL_RES for m in [rx.search(f or "")] if m), None)
        if vm:
            ctx.add("FAKE_VOICEMAIL", "high", "Fake voicemail notification",
                    f'"{vm.group(0).strip()}" in subject or sender name, with links or attachments', "T1566.002", 25)
        fx = next((m for f in fields + [flat[:600]] for m in [_FAX_RE.search(f or "")] if m), None)
        if fx:
            ctx.add("FAKE_FAX", "high", "Fake fax notification", f'"{fx.group(0)}" with links or attachments',
                    "T1566.002", 25)
        sd = next((m for f in [subject, flat[:1500]] for m in [_SHARED_DOC_RE.search(f or "")] if m), None)
        off = [u for u in links if registrable(_host(u)) not in _ALL_BRAND_DOMAINS
               and registrable(_host(u)) != registrable(from_dom or "-")]
        if sd and (off or untrusted):
            ctx.add("FAKE_SHARED_DOC", "medium", "Fake shared-document notification",
                    f'"{sd.group(0)}"' + (f" links to {defang(_host(off[0]))}" if off else ""), "T1566.002", 15)

    # -- Free hosting, file sharing, IPFS
    cred_context = s.get("credential", 0) >= 3 or any(
        f.rule_id in ("FAKE_VOICEMAIL", "FAKE_FAX", "FAKE_SHARED_DOC", "FORM_PASSWORD") for f in ctx.findings)
    for url in links:
        host = _host(url)
        path = urllib.parse.urlsplit(url).path.lower() if "://" in url else ""
        if ("ipfs" in host and registrable(host) != "ipfs.com") or re.search(r"[./-]ipfs[./-]", path + "/"):
            # Sublime "Link: IPFS" (19fa6442-83b9-5479-ba04-61906b595929)
            ctx.add("LINK_IPFS", "high", "Link to an IPFS gateway (common phishing host)", defang(url[:120]),
                    "T1583.006", 25)
            continue
        hosted = _host_matches(host, FREE_SUBDOMAIN_HOSTS + FREE_FILE_HOSTS)
        if hosted and registrable(host) != registrable(from_dom or "-"):
            if cred_context:
                # Sublime "Credential phishing: hyperlinked image to free file host" family and
                # "attachment_free_subdomain_suspicious_link_language".
                ctx.add("FREE_HOST_CRED", "high", "Credential lure links to a free hosting or file-sharing site",
                        f"{defang(host)} ({hosted})", "T1583.006", 25)
            else:
                ctx.add("FREE_HOST_LINK", "low", "Link to a free hosting or file-sharing site",
                        f"{defang(host)} ({hosted})", "T1583.006", 5)

    # -- QR code lure and image-only body
    qr = _QR_RE.search(flat[:5000]) if flat else None
    images = [a for a in ctx.attachments if a.get("content_type", "").startswith("image/")
              or a.get("content_type") == "application/pdf"]
    body_html = getattr(ctx, "body_html", [])
    img_tags = sum(len(re.findall(r"<img\b", h, re.I)) for h in body_html)
    visible = len(" ".join(t for t in ctx.texts if t).split())
    image_only = bool(body_html) and img_tags >= 1 and visible <= 12
    if qr and (images or image_only or img_tags):
        ctx.add("QR_LURE", "high", "QR-code lure (quishing): asks to scan a code with a phone",
                f'"{qr.group(0)}"', "T1566.001" if images else "T1566.002", 25)
    if image_only and not report.subject.lower().startswith("photo"):
        ctx.add("IMAGE_ONLY_BODY", "low", "Body is an image with almost no text (hides lure from text filters)",
                f"{img_tags} image(s), {visible} words of text", "T1566", 8)

    # -- HTML smuggling in the body itself
    for html in body_html:
        if re.search(r"<script\b", html, re.I) and any(rx.search(html[:300_000]) for rx in _ATOB_RES[:6]):
            # Sublime "HTML smuggling with atob in message body" (0f86851f-3ec4-50b6-ba1a-cba096642d0e)
            ctx.add("HTML_SMUGGLING_ATOB", "critical", "HTML smuggling: message body decodes hidden content with atob",
                    "script calls atob() in the HTML body", "T1027.006", 30)
            break

    # -- Fake thread and reply-chain mismatch (needs real headers)
    if is_email and full_eml and is_reply_subject(subject) and not has_thread_headers:
        signals = [n for n, ok in (
            ("payment request", s.get("financial", 0) >= 3), ("credential lure", s.get("credential", 0) >= 3),
            ("urgency", s.get("urgency", 0) >= 2), ("free-mail sender", freemail),
            ("Reply-To mismatch", reply_mismatch),
            ("lookalike sender", any(f.rule_id in ("DOMAIN_LOOKALIKE", "DISPLAY_NAME_BRAND") for f in ctx.findings)),
        ) if ok]
        if len(signals) >= 2:
            # Sublime "Fake thread with suspicious indicators" (c2e18a57-1f52-544f-bb6d-a578e286cf89)
            ctx.add("FAKE_THREAD", "medium", "Fake reply thread: RE/FW subject without In-Reply-To or References",
                    "signals: " + ", ".join(signals[:4]), "T1566", 15)
        quoted = re.findall(r"(?im)^\s*>?\s*from:\s*[^\n<@]*<?[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", body)
        other = [d.lower() for d in quoted if from_dom and registrable(d.lower()) != registrable(from_dom)]
        if other and (freemail or reply_mismatch):
            # Sublime "Fake message thread - Untrusted sender with a mismatched freemail reply-to address"
            # (ca64e819-576b-574a-abcc-63f1916e8a41)
            ctx.add("REPLY_CHAIN_MISMATCH", "medium", "Quoted thread is from a different domain than the sender",
                    f"quoted From {defang(other[0])}, sender {defang(from_dom)}", "T1656", 12)

    # -- Zero-width characters and Unicode confusables in subject or display name
    for label, value in (("subject", subject), ("sender name", display)):
        zw = len(_ZERO_WIDTH_RE.findall(value or ""))
        if zw >= 10 and (links or ctx.attachments):
            # Sublime "Evasion: Zero-width character stuffing in subject or sender name"
            # (9342c8f9-8384-5dfb-945f-4f4438e6f32d)
            ctx.add("ZERO_WIDTH_STUFFING", "medium", "Zero-width characters stuffed into the " + label,
                    f"{zw} invisible characters", "T1036", 20)
        elif zw:
            ctx.add("ZERO_WIDTH_CHARS", "low", "Invisible characters in the " + label,
                    f"{zw} zero-width character(s)", "T1036", 8)
        for word in re.findall(r"\w+", value or ""):
            sc = _scripts(word)
            if "LATIN" in sc and sc & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}:
                ctx.add("UNICODE_CONFUSABLE", "high", "Look-alike Unicode letters in the " + label,
                        f'"{word}" mixes {", ".join(sorted(sc))} letters', "T1036", 20)
                break

    # -- Sender infrastructure hints (no weight: no sender history offline)
    mid_dom = meta.get("message_id_domain", "")
    if mid_dom and from_dom and registrable(mid_dom) != registrable(from_dom) and (freemail or reply_mismatch or untrusted):
        ctx.add("HDR_MSGID_MISMATCH", "info", "Message-ID domain differs from the sender",
                f"Message-ID from {defang(mid_dom)}, From {defang(from_dom)}; no sender history is available offline",
                "", 0)


# --------------------------------------------------------------------------- classification

def classify(report) -> tuple[str, list[str]]:
    ids = {f.rule_id for f in report.findings if f.severity != "info" or f.weight}
    if report.verdict == "clean":
        label = "Legitimate"
    elif ids & CALLBACK_RULES and not ids & (BEC_RULES - {"LURE_BEC_PAYMENT"}):
        label = "Callback phishing"
    elif ids & BEC_RULES:
        label = "BEC (payroll diversion)" if "PAYROLL_FRAUD" in ids else "BEC"
    elif ids & MALWARE_RULES:
        label = "Malware delivery"
    elif ids & CRED_RULES or report.urls:
        label = "Credential phishing"
    elif ids and ids <= SPAM_RULES:
        label = "Spam"
    else:
        label = "Phishing"
    techniques: list[str] = []
    if label != "Legitimate":
        extra = {
            "BEC": ["T1656", "T1566"],
            "BEC (payroll diversion)": ["T1656", "T1566"],
            "Callback phishing": ["T1566.004", "T1598.004"],
            "Malware delivery": ["T1566.001", "T1204.002"],
            "Credential phishing": ["T1566.001" if any(a.get("risky") for a in report.attachments) or not report.urls
                                    else "T1566.002", "T1598.003"],
        }.get(label, ["T1566"])
        found = [f.mitre for f in report.findings if f.mitre]
        for t in extra + found:
            if t and t not in techniques:
                techniques.append(t)
        # Drop the bare parent when a sub-technique is listed.
        techniques = [t for t in techniques if not (t == "T1566" and any(x.startswith("T1566.") for x in techniques))]
    return label, techniques[:7]


def mitre_line(techniques: list[str]) -> str:
    return ", ".join(f"{t} {MITRE_NAMES[t]}" if t in MITRE_NAMES else t for t in techniques)
