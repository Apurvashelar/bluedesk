"""Phish Agent analysis engine: offline, stdlib-only email/URL phishing triage.

What this replicates (logic re-implemented in pure Python; no code vendored):

* ninoseki/eml_analyzer -- RFC 822 parsing of headers, bodies (base64 / quoted-printable,
  HTML-only, nested message/rfc822) and attachments with SHA-256 hashes.
* ThePhish / emailrep-style observable extraction -- URLs, domains and hashes pulled out of
  headers, text, HTML (href/src/action/meta refresh) and HTML attachments, refanged and deduped,
  then handed to an optional threat-intel ``enrich`` callback.
* Sublime Security open rules concepts -- display-name impersonation, Reply-To / Return-Path
  mismatch, brand lookalike and cousin domains (homoglyphs, edit distance, brand-in-subdomain,
  punycode), credential-lure language, HTML smuggling attachments, off-domain credential forms.
* MITRE ATT&CK mapping -- T1566.001 (Spearphishing Attachment), T1566.002 (Spearphishing Link),
  T1598 (Phishing for Information), T1656 (Impersonation), T1583.001 (Acquire Domains),
  T1056.003 (Web Portal Capture).

The lure scoring is "NLP lure/sentiment analysis (lexicon-based)": weighted phrase lexicons.
There is no machine-learning model here. This module makes no network calls; vendor
reputation only appears when the caller supplies ``enrich`` and it returns lines.
"""

from __future__ import annotations

import email
import hashlib
import io
import ipaddress
import re
import unicodedata
import urllib.parse
import zipfile
from dataclasses import dataclass, field
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Callable

try:  # Keep the existing local IOC behaviour (Safe Browsing test pages).
    from bluedesk.logic import _LOCAL_MALICIOUS_URLS as _LOCAL_BAD
except Exception:  # pragma: no cover - logic import should always work
    _LOCAL_BAD = frozenset(
        {
            "http://testsafebrowsing.appspot.com/s/phishing.html",
            "https://testsafebrowsing.appspot.com/s/phishing.html",
        }
    )

AGENT = "Phish Agent"
MAX_CHARS = 3500
ENRICH_CAP = 10

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule_id: str
    severity: str  # critical | high | medium | low | info
    title: str
    evidence: str
    mitre: str = ""
    weight: int = 0


@dataclass
class PhishReport:
    verdict: str = "clean"  # malicious | suspicious | clean
    score: int = 0
    sender: str = ""
    subject: str = ""
    findings: list[Finding] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    attachments: list[dict] = field(default_factory=list)
    enrichment: list[str] = field(default_factory=list)
    input_kind: str = "text"  # eml | headers+body | html | text | url
    auth: dict = field(default_factory=dict)  # spf/dkim/dmarc -> result
    lure: dict = field(default_factory=dict)  # category -> {"score": int, "phrases": [...]}
    hops: int = 0  # Received header count (eml_analyzer style)
    origin_ip: str = ""  # first public IP from the bottom-most Received hop or X-Originating-IP
    classification: str = ""  # Credential phishing | BEC | Callback phishing | Malware delivery | Spam | Legitimate
    mitre: list = field(default_factory=list)  # ATT&CK technique ids
    extra: dict = field(default_factory=dict)  # rule side data, e.g. callback_numbers


# --------------------------------------------------------------------------- reference data

BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me", "paypalobjects.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com",
                  "outlook.com", "sharepoint.com", "onedrive.com", "azure.com", "windows.net", "msft.net"),
    "office365": ("office365.com", "office.com", "microsoft.com", "microsoftonline.com"),
    "outlook": ("outlook.com", "microsoft.com", "live.com", "office.com"),
    "onedrive": ("onedrive.com", "live.com", "microsoft.com", "sharepoint.com"),
    "sharepoint": ("sharepoint.com", "microsoft.com"),
    "google": ("google.com", "gmail.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
               "youtube.com", "googlemail.com", "withgoogle.com"),
    "apple": ("apple.com", "icloud.com", "me.com"),
    "icloud": ("icloud.com", "apple.com"),
    "amazon": ("amazon.com", "amazonaws.com", "amazon.co.uk", "amazonses.com", "a2z.com"),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com", "dropboxusercontent.com", "dropboxmail.com"),
    "okta": ("okta.com", "oktacdn.com"),
    "github": ("github.com", "githubusercontent.com", "github.io", "githubassets.com"),
    "chase": ("chase.com", "jpmorganchase.com", "jpmorgan.com"),
    "wellsfargo": ("wellsfargo.com", "wf.com"),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "netflix": ("netflix.com", "nflxext.com"),
    "linkedin": ("linkedin.com", "licdn.com"),
    "adobe": ("adobe.com", "adobesign.com", "adobelogin.com"),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com", "dhl.de"),
    "ups": ("ups.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "metamask": ("metamask.io",),
    "facebook": ("facebook.com", "fb.com", "facebookmail.com"),
    "instagram": ("instagram.com",),
    "zoom": ("zoom.us",),
    "slack": ("slack.com",),
    "stripe": ("stripe.com",),
}
_ALL_BRAND_DOMAINS = frozenset(d for doms in BRANDS.values() for d in doms)
# Display-name brand words (spaced forms included).
_BRAND_NAMES = {
    "paypal": "paypal", "microsoft": "microsoft", "office 365": "office365", "office365": "office365",
    "microsoft 365": "microsoft", "outlook": "outlook", "onedrive": "onedrive", "sharepoint": "sharepoint",
    "google": "google", "apple": "apple", "icloud": "icloud", "amazon": "amazon", "docusign": "docusign",
    "dropbox": "dropbox", "okta": "okta", "github": "github", "chase": "chase", "wells fargo": "wellsfargo",
    "bank of america": "bankofamerica", "netflix": "netflix", "linkedin": "linkedin", "adobe": "adobe",
    "fedex": "fedex", "dhl": "dhl", "ups": "ups", "coinbase": "coinbase", "binance": "binance",
    "metamask": "metamask", "facebook": "facebook", "instagram": "instagram", "zoom": "zoom",
    "slack": "slack", "stripe": "stripe",
}
_FREEMAIL = frozenset(
    {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "aol.com",
     "icloud.com", "me.com", "protonmail.com", "proton.me", "gmx.com", "gmx.net", "mail.com",
     "yandex.com", "yandex.ru", "zoho.com", "tutanota.com", "msn.com"}
)
_EXEC_WORDS = re.compile(
    r"\b(ceo|cfo|coo|cto|ciso|president|chairman|founder|co-founder|chief|director|vp|vice president|"
    r"payroll|human resources|hr|it support|helpdesk|help desk|it department|administrator|accounts payable)\b",
    re.I,
)
_SHORTENERS = frozenset(
    {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
     "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "lnkd.in", "bl.ink", "short.io", "v.gd"}
)
_SUSPICIOUS_TLDS = frozenset(
    {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work",
     "support", "rest", "cam", "icu", "buzz", "cyou", "sbs", "quest", "monster", "lol", "fit", "bar"}
)
_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"})

_EXEC_EXT = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".hta", ".lnk", ".bat", ".cmd", ".ps1",
             ".msi", ".jar", ".wsf", ".com", ".pif", ".cpl", ".reg", ".dll", ".one"}
_DISK_EXT = {".iso", ".img", ".vhd", ".vhdx"}
_HTML_EXT = {".html", ".htm", ".shtml", ".xhtml", ".svg", ".mht", ".mhtml"}
_MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xlsb"}
_ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".ace"}
_DECOY_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png", ".rtf", ".csv"}
_EXT_MIME = {
    ".pdf": ("application/pdf",),
    ".html": ("text/html",), ".htm": ("text/html",),
    ".svg": ("image/svg+xml",),
    ".png": ("image/png",), ".jpg": ("image/jpeg",), ".jpeg": ("image/jpeg",),
    ".zip": ("application/zip", "application/x-zip-compressed", "application/x-zip"),
    ".txt": ("text/plain",),
    ".docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",),
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",),
}

# Weighted lexicons: category -> {phrase: weight}. Matching is case-insensitive, word-bounded.
LEXICON: dict[str, dict[str, int]] = {
    "urgency": {
        "urgent": 2, "urgently": 2, "immediately": 2, "immediate action": 3, "action required": 3,
        "within 24 hours": 3, "within 48 hours": 3, "within 30 minutes": 3, "within the hour": 3,
        "as soon as possible": 1, "asap": 2, "final notice": 3, "final warning": 3, "expires today": 3,
        "right away": 2, "right now": 1, "today only": 1, "deadline": 1, "time sensitive": 2, "quickly": 1,
        "before end of day": 2, "by end of day": 2,
    },
    "fear": {
        "suspended": 3, "suspension": 3, "locked": 2, "will be closed": 3, "will be deleted": 3,
        "permanently deleted": 3, "unauthorized": 2, "unusual sign-in": 3, "unusual activity": 3,
        "new sign-in": 2, "security alert": 2, "compromised": 2, "legal action": 3, "deactivated": 3,
        "terminated": 2, "disabled": 2, "breach": 1, "failed delivery": 2, "mailbox is full": 3,
        "storage is full": 2, "password expires": 3, "password will expire": 3,
    },
    "credential": {
        "verify your account": 3, "verify your identity": 3, "confirm your password": 3,
        "confirm your identity": 3, "re-enter your password": 3, "update your credentials": 3,
        "validate your account": 3, "sign in to": 1, "log in to": 1, "login": 1, "password": 2,
        "credentials": 2, "mfa": 1, "authenticate": 1, "keep the same password": 3,
        "review the document": 1, "review and sign": 2, "shared a document": 2, "view document": 2,
        "access the document": 2, "verify": 1,
    },
    "financial": {
        "gift card": 4, "gift cards": 4, "itunes card": 4, "google play card": 4, "apple card": 2,
        "scratch the back": 4, "wire transfer": 3, "wire the": 2, "bank details": 3, "routing number": 3,
        "account number": 2, "invoice": 1, "payment": 1, "overdue": 2, "outstanding balance": 2,
        "bitcoin": 2, "crypto wallet": 2, "seed phrase": 4, "recovery phrase": 4, "refund": 1,
        "purchase": 1, "change of bank": 3, "new bank account": 3,
    },
    "authority": {
        "ceo": 2, "cfo": 2, "president": 1, "it department": 2, "it support": 2, "helpdesk": 2,
        "help desk": 2, "administrator": 2, "compliance": 1, "hr department": 2, "legal department": 2,
        "on behalf of": 1, "security team": 1, "irs": 2,
    },
    "secrecy": {
        "keep this confidential": 3, "confidential": 1, "between us": 3, "don't tell": 3,
        "do not tell": 3, "discreet": 3, "i'm in a meeting": 3, "in a meeting": 2, "can't talk": 3,
        "cannot talk": 3, "are you available": 2, "are you at your desk": 3, "quick favor": 3,
        "quick favour": 3, "surprise for": 2, "text me": 2, "reply with the codes": 4, "send me the codes": 4,
    },
    "reward": {
        "you have won": 3, "you've won": 3, "winner": 2, "prize": 2, "claim your": 2, "lottery": 3,
        "congratulations": 1, "reward": 1, "bonus": 1, "unclaimed": 2, "free gift": 2,
    },
}
_LEX_RE = {
    cat: [(p, w, re.compile(r"(?<![\w])" + re.escape(p) + r"(?![\w])", re.I)) for p, w in phrases.items()]
    for cat, phrases in LEXICON.items()
}

_HOMOGLYPHS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "!": "i",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "һ": "h", "ԁ": "d", "ɡ": "g",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
})

_URL_RE = re.compile(r"""(?:https?|ftp)://[^\s<>"'`{}|\\^]+|\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s<>"'`]*""", re.I)
_DATA_URI_RE = re.compile(r"\bdata:[a-z]+/[a-z0-9.+-]+[;,][^\s\"'<>]{0,60}", re.I)
# Marker search runs per whitespace token (linear time; no backtracking over long blobs).
_DEFANG_MARK_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|hxxps?|\[:\]", re.I)
_TOKEN_SPLIT_RE = re.compile(r"[\s<>\"']+")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$", re.I)
_HEADER_LINE_RE = re.compile(
    r"^(from|to|cc|subject|date|received|return-path|reply-to|message-id|mime-version|content-type|"
    r"authentication-results|arc-authentication-results|received-spf|dkim-signature|delivered-to|"
    r"x-[a-z0-9-]+|sender|list-unsubscribe|thread-topic|importance):[ \t]*\S?",
    re.I,
)
_AUTH_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|hardfail|bestguesspass)\b",
    re.I,
)


# --------------------------------------------------------------------------- small helpers

def refang(text: str) -> str:
    """Undo common defanging: hxxp, [.], (.), (dot), [:], [at]."""
    out = re.sub(r"\bhxxp(s?)", r"http\1", text, flags=re.I)
    out = re.sub(r"\bh\*\*p(s?)", r"http\1", out, flags=re.I)
    out = re.sub(r"\s*[\[\(\{](?:\.|dot)[\]\)\}]\s*", ".", out, flags=re.I)
    out = re.sub(r"\[:\]", ":", out)
    out = re.sub(r"\[(?:@|at)\]", "@", out, flags=re.I)
    out = out.replace("[/]", "/")
    return out


def defang(value: str) -> str:
    """Make a URL or domain non-clickable for chat output."""
    out = re.sub(r"^http", "hxxp", value, flags=re.I)
    out = re.sub(r"^ftp", "fxp", out, flags=re.I)
    m = re.match(r"^([a-z]+://)?([^/?#]*)(.*)$", out, re.I | re.S)
    if not m:
        return out.replace(".", "[.]")
    scheme, host, rest = m.group(1) or "", m.group(2), m.group(3)
    return scheme + host.replace(".", "[.]") + rest


def _defang_url(value: str) -> str:
    """Defang a URL including any URL nested in its query string (redirect targets)."""
    out = defang(value)
    out = re.sub(r"(?i)(?<!^)https?(?=(?::|%3a)(?://|%2f%2f))", lambda m: "hxxp" + m.group(0)[4:], out)
    return out


def _defang_text(text: str) -> str:
    """Defang URLs and bare domains inside free text such as a Subject line."""
    out = re.sub(r"\bhttp", "hxxp", text or "", flags=re.I)
    return re.sub(r"\b((?:[a-z0-9-]{1,63}\.){1,10}[a-z]{2,24})\b",
                  lambda m: m.group(1).replace(".", "[.]"), out, flags=re.I)


def _defang_sender(sender: str) -> str:
    return re.sub(r"@([\w.-]+)", lambda m: "@" + m.group(1).replace(".", "[.]"), sender)


def _host(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
        return (parsed.hostname or "").strip(".").lower()
    except ValueError:
        return ""


def registrable(host: str) -> str:
    """Approximate eTLD+1 without the public suffix list."""
    host = (host or "").strip(".").lower()
    if not host or _is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    # Decimal / hex encoded IPv4 like http://3232235777/ or 0xC0A80001
    return bool(re.fullmatch(r"(?:0x[0-9a-f]{8}|\d{8,10})", host, re.I))


def _domain_of(addr: str) -> str:
    _name, address = parseaddr(addr or "")
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip(">").lower()


def _max_distance(brand: str) -> int:
    """Edit-distance budget: 2 for 7+ letter brands, 1 for 6; shorter brands need exact homoglyphs."""
    return 2 if len(brand) >= 7 else 1 if len(brand) == 6 else 0


def _is_domain(value: str) -> bool:
    return 3 < len(value) <= 253 and bool(_DOMAIN_RE.match(value))


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _normalize_label(label: str) -> str:
    text = unicodedata.normalize("NFKD", label.lower())
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = text.translate(_HOMOGLYPHS)
    return text.replace("rn", "m").replace("vv", "w")


def _decode_idn(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def _safe_header(msg: Message, name: str) -> str:
    try:
        value = msg.get(name)
        if value is None:
            return ""
        try:
            return str(make_header(decode_header(str(value)))).strip()
        except Exception:
            return str(value).strip()
    except Exception:
        return ""


def _safe_headers(msg: Message, name: str) -> list[str]:
    try:
        values = msg.get_all(name) or []
    except Exception:
        return []
    out = []
    for value in values:
        try:
            out.append(str(make_header(decode_header(str(value)))))
        except Exception:
            out.append(str(value))
    return out


def _decode_payload(part: Message) -> bytes:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if isinstance(payload, bytes):
        return payload
    raw = part.get_payload()
    return raw.encode("utf-8", "replace") if isinstance(raw, str) else b""


def _to_text(data: bytes, part: Message | None = None) -> str:
    charset = "utf-8"
    if part is not None:
        try:
            charset = part.get_content_charset() or "utf-8"
        except Exception:
            charset = "utf-8"
    try:
        return data.decode(charset, "replace")
    except (LookupError, TypeError):
        return data.decode("utf-8", "replace")


# --------------------------------------------------------------------------- HTML parsing

class _HtmlScan(HTMLParser):
    """Collect links, anchor text, forms, and visible text from an HTML body."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.text: list[str] = []
        self.outside: list[str] = []
        self._anchor: list | None = None
        self._form: dict | None = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a" and a.get("href"):
            self._anchor = [a["href"].strip(), []]
            self.links.append(a["href"].strip())
        for key in ("src", "background", "data-src"):
            if a.get(key):
                self.links.append(a[key].strip())
        if tag == "form":
            self._form = {"action": a.get("action", "").strip(), "password": False, "fields": 0}
            self.forms.append(self._form)
            if self._form["action"]:
                self.links.append(self._form["action"])
        if tag == "input":
            if self._form is None:  # input outside a form still matters
                self._form = {"action": "", "password": False, "fields": 0}
                self.forms.append(self._form)
            self._form["fields"] += 1
            if a.get("type", "").lower() == "password" or "pass" in a.get("name", "").lower():
                self._form["password"] = True
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\">\s]+)", a.get("content", ""), re.I)
            if m:
                self.links.append(m.group(1))

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._anchor is not None:
            self.anchors.append((self._anchor[0], " ".join("".join(self._anchor[1]).split())))
            self._anchor = None
        if tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._anchor is not None:
            self._anchor[1].append(data)
        else:  # anchor display text is a claim, not a link; keep it out of URL extraction
            self.outside.append(data)


def _scan_html(html: str) -> _HtmlScan:
    scan = _HtmlScan()
    try:
        scan.feed(html)
        scan.close()
    except Exception:
        pass
    return scan


# --------------------------------------------------------------------------- URL helpers

def unwrap_url(url: str) -> tuple[str, str]:
    """Decode Microsoft SafeLinks, Proofpoint URLDefense v2/v3 and Google redirect wrappers."""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        query = urllib.parse.parse_qs(parsed.query)
        if host.endswith("safelinks.protection.outlook.com") and query.get("url"):
            return query["url"][0], "Microsoft SafeLinks"
        if host == "urldefense.proofpoint.com" and query.get("u"):
            inner = query["u"][0].replace("-", "%").replace("_", "/")
            return urllib.parse.unquote(inner), "Proofpoint URLDefense v2"
        if host == "urldefense.com":
            m = re.search(r"/v3/__(.+?)__;", url)
            if m:
                return m.group(1), "Proofpoint URLDefense v3"
        if host in ("www.google.com", "google.com") and parsed.path == "/url" and (query.get("q") or query.get("url")):
            return (query.get("q") or query.get("url"))[0], "Google redirect"
    except ValueError:
        pass
    return url, ""


def _clean_url(url: str) -> str:
    url = url.strip().strip("'\"").rstrip(").,;:!?]>}")
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


# --------------------------------------------------------------------------- input detection

def looks_like_email(text: str) -> bool:
    """True only for real header blocks (From:/Received: plus another header line)."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not text or not isinstance(text, str):
        return False
    lines = text.lstrip().splitlines()[:60]
    names = []
    for line in lines:
        if not line.strip():
            break
        if line[:1] in (" ", "\t"):
            continue
        m = _HEADER_LINE_RE.match(line)
        if m:
            names.append(m.group(1).lower())
    return ("from" in names or "received" in names) and len(names) >= 2


def _detect_kind(text: str) -> str:
    if looks_like_email(text):
        head = text.lstrip().split("\n\n", 1)[0].lower()
        if re.search(r"^(mime-version|received|message-id|content-type|authentication-results):", head, re.M):
            return "eml"
        return "headers+body"
    if re.search(r"<\s*(html|body|a\s|form|div|table|img|p[\s>]|span|meta)", text, re.I):
        return "html"
    token = refang(text.strip())
    if token and len(token.split()) == 1:
        if len(token) <= 2048 and (_URL_RE.fullmatch(token) or _is_domain(token.rstrip("/"))):
            return "url"
    return "text"


# --------------------------------------------------------------------------- the engine

class _Ctx:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.urls: list[str] = []
        self.domains: list[str] = []
        self.texts: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self.forms: list[dict] = []
        self.attachments: list[dict] = []
        self.sender_domain = ""
        self.checked_domains: set[str] = set()
        self.meta: dict = {}
        self.body_html: list[str] = []
        self.redirects: list[tuple[str, str]] = []

    def add(self, rule_id, severity, title, evidence, mitre="", weight=0):
        evidence = evidence if len(evidence) <= 220 else evidence[:217] + "..."
        for f in self.findings:
            if f.rule_id == rule_id and f.evidence == evidence:
                return
        self.findings.append(Finding(rule_id, severity, title, evidence, mitre, weight))

    def add_url(self, raw: str) -> None:
        if not raw:
            return
        raw = refang(raw.strip())
        low = raw.lower()
        if low.startswith(("mailto:", "tel:", "#", "cid:", "javascript:void")):
            return
        if low.startswith("data:"):
            self.add("URL_DATA_URI", "high", "data: URI embedded in message",
                     raw[:60], "T1566.002", 20)
            return
        if low.startswith("javascript:"):
            self.add("URL_JAVASCRIPT", "high", "javascript: link in message", raw[:60], "T1566.002", 20)
            return
        if not re.match(r"^(?:https?|ftp)://", low) and not low.startswith("www."):
            return
        url = _clean_url(raw)
        target, wrapper = unwrap_url(url)
        if wrapper:
            self.add("URL_WRAPPER_DECODED", "info", f"{wrapper} wrapper decoded",
                     _defang_url(target), "", 0)
            if wrapper == "Google redirect":
                self.redirects.append((url, target))
            url = _clean_url(target)
        if url not in self.urls:
            self.urls.append(url)
        host = _host(url)
        if host and host not in self.domains:
            self.domains.append(host)

    def add_domain(self, host: str) -> None:
        host = (host or "").strip(".").lower()
        if host and host not in self.domains:
            self.domains.append(host)


def analyze(raw: str | bytes, enrich: Callable[[list[str]], list[str]] | None = None) -> PhishReport:
    """Analyze an email, HTML, text, or URL. Never raises."""
    try:
        return _analyze(raw, enrich)
    except Exception as exc:  # last-resort guard: the agent must always answer
        report = PhishReport(input_kind="text")
        report.findings.append(Finding("ENGINE_ERROR", "info", "Analysis engine error",
                                       f"{type(exc).__name__}: input could not be fully parsed"))
        return report


def _analyze(raw, enrich) -> PhishReport:
    data_bytes: bytes | None = None
    if isinstance(raw, (bytes, bytearray)):
        data_bytes = bytes(raw)
        text = data_bytes.decode("utf-8", "replace")
    elif isinstance(raw, str):
        text = raw
    else:
        text = "" if raw is None else str(raw)

    stripped = text.strip()
    printable = sum(1 for ch in stripped if ch.isprintable() or ch in "\r\n\t")
    if not stripped or not re.search(r"[A-Za-z0-9]{2}", stripped) or (
        len(stripped) > 20 and printable / len(stripped) < 0.85
    ):
        return PhishReport(
            verdict="clean", score=0, input_kind="text",
            findings=[Finding("NOTHING_TO_ANALYZE", "info", "Nothing to analyze",
                              "Input was empty or not readable text. Paste a raw .eml, headers+body, HTML, text, or a URL.")],
        )

    kind = _detect_kind(stripped)
    ctx = _Ctx()
    report = PhishReport(input_kind=kind)

    if kind in ("eml", "headers+body"):
        # Drop chat chatter before the first header line ("check this email\nFrom: ...").
        lines = stripped.splitlines(keepends=True)
        start = next((i for i, line in enumerate(lines) if _HEADER_LINE_RE.match(line)), 0)
        if data_bytes is not None and start == 0:
            msg = email.message_from_bytes(data_bytes.lstrip())
        else:
            msg = email.message_from_string("".join(lines[start:]))
        _analyze_message(msg, ctx, report)
    elif kind == "html":
        ctx.body_html.append(stripped)
        _ingest_html(stripped, ctx)
    elif kind == "url":
        token = refang(stripped)
        if _is_domain(token.rstrip("/")) and "://" not in token:
            ctx.add_domain(token.rstrip("/"))
        else:
            ctx.add_url(token)
        ctx.texts.append("")
    else:
        ctx.texts.append(stripped)
        for url in _URL_RE.findall(refang(stripped)):
            ctx.add_url(url)

    # Defanged IOCs inside any text (hxxp, [.], (dot)) -> refang and collect.
    for body in [stripped] + ctx.texts:
        for token in _TOKEN_SPLIT_RE.split(body):
            if not (3 < len(token) <= 2048) or not _DEFANG_MARK_RE.search(token):
                continue
            fixed = refang(token).strip(".,;:()[]<>\"'")
            if "://" in fixed:
                ctx.add_url(fixed)
            elif _is_domain(fixed):
                ctx.add_domain(fixed)

    from bluedesk.skills import phish_rules

    phish_rules.expand_redirects(ctx)
    _check_urls(ctx)
    _check_domains(ctx)
    _check_forms(ctx)
    lure = _lure(" \n".join(ctx.texts + [report.subject]), ctx, bool(ctx.urls))
    report.lure = lure
    phish_rules.apply(ctx, report, lure)

    report.urls = ctx.urls
    report.domains = ctx.domains
    report.attachments = ctx.attachments

    # Optional threat-intel enrichment: one call, deduped, capped IOC list.
    if enrich is not None:
        iocs: list[str] = []
        ranked = sorted(ctx.attachments, key=lambda a: not a.get("risky"))  # risky hashes first
        hashes = [a["sha256"] for a in ranked if a.get("sha256")]
        for value in hashes + ctx.urls + ctx.domains:
            if value and value not in iocs:
                iocs.append(value)
        iocs = iocs[:ENRICH_CAP]
        if iocs:
            try:
                lines = enrich(list(iocs))
                if isinstance(lines, str):
                    lines = [lines]
                report.enrichment = [str(line) for line in (lines or []) if line is not None and str(line).strip()][:20]
            except Exception:
                report.enrichment = []
                ctx.add("ENRICH_UNAVAILABLE", "info", "Threat intel enrichment unavailable",
                        "The enrichment lookup failed; verdict uses local analysis only.", "", 0)
            for line in report.enrichment:
                m = re.search(r"\b(\d+)\s*/\s*(\d+)\s+engines?", line, re.I)
                if (m and int(m.group(1)) > 0) or re.search(r"verdict:\s*malicious|\bknown[- ]malicious\b", line, re.I):
                    ctx.add("INTEL_HIT", "high", "Threat intel source flags an indicator", line, "T1566.002", 35)
                    break

    report.findings = sorted(ctx.findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.weight))
    report.score = _score(report.findings)
    report.verdict = "malicious" if report.score >= 70 else "suspicious" if report.score >= 35 else "clean"
    try:
        report.classification, report.mitre = phish_rules.classify(report)
    except Exception:  # pragma: no cover
        report.classification, report.mitre = "", []
    if not [f for f in report.findings if f.severity != "info"]:
        report.findings.append(Finding("NO_INDICATORS", "info", "No phishing indicators found",
                                       "Header, link, attachment, and lure checks found nothing notable."))
    return report


def _score(findings: list[Finding]) -> int:
    best: dict[str, int] = {}
    for f in findings:
        if abs(f.weight) > abs(best.get(f.rule_id, 0)):
            best[f.rule_id] = f.weight
    total = sum(best.values())
    if "LOCAL_IOC" in best:
        total = max(total, 90)
    return max(0, min(100, total))


def _analyze_message(msg: Message, ctx: _Ctx, report: PhishReport) -> None:
    # Forwarded report (employee forwards the phish as an attachment): analyse the inner message.
    inner = None
    try:
        for part in msg.walk():
            if part.get_content_type() == "message/rfc822":
                payload = part.get_payload()
                if isinstance(payload, list) and payload:
                    inner = payload[0]
                    break
    except Exception:
        inner = None
    primary = msg
    if inner is not None and isinstance(inner, Message):
        outer_from = _safe_header(msg, "From")
        primary = inner
        ctx.add("FORWARDED_REPORT", "info", "Analyzed the attached (forwarded) message",
                f"Outer message from {_defang_sender(outer_from) or 'unknown'} carried a message/rfc822 attachment.", "", 0)

    sender = _safe_header(primary, "From")
    report.sender = sender
    report.subject = _safe_header(primary, "Subject")
    _check_headers(primary, ctx, report)
    _walk_parts(primary, ctx)


def _check_headers(msg: Message, ctx: _Ctx, report: PhishReport) -> None:
    from_raw = report.sender
    display, address = parseaddr(from_raw)
    from_dom = _domain_of(from_raw)
    ctx.sender_domain = from_dom
    if from_dom:
        ctx.add_domain(from_dom)

    # 1. Authentication results (first header = closest to the receiving MTA).
    auth: dict[str, str] = {}
    sources = (_safe_headers(msg, "Authentication-Results") + _safe_headers(msg, "ARC-Authentication-Results"))
    for value in sources:
        for mech, result in _AUTH_RE.findall(value):
            auth.setdefault(mech.lower(), result.lower())
    for value in _safe_headers(msg, "Received-SPF"):
        m = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)", value, re.I)
        if m:
            auth.setdefault("spf", m.group(1).lower())
    report.auth = auth
    received = _safe_headers(msg, "Received")
    try:
        from bluedesk.skills.phish_rules import received_summary
        report.hops, report.origin_ip = received_summary(received, _safe_header(msg, "X-Originating-IP")
                                                         or _safe_header(msg, "X-Sender-IP"))
    except Exception:
        pass
    message_id = _safe_header(msg, "Message-ID")
    mid = re.search(r"@([\w.-]+)>?\s*$", message_id)
    ctx.meta.update({
        "display": display or "", "from_dom": from_dom, "received": received, "message_id": message_id,
        "message_id_domain": mid.group(1).lower().strip(".") if mid else "",
        "in_reply_to": _safe_header(msg, "In-Reply-To"), "references": _safe_header(msg, "References"),
    })
    dmarc, spf, dkim = auth.get("dmarc"), auth.get("spf"), auth.get("dkim")
    if dmarc in ("fail", "permerror"):
        ctx.add("AUTH_DMARC_FAIL", "high", "DMARC failed", f"dmarc={dmarc} for From domain {defang(from_dom)}", "T1566", 25)
    if spf in ("fail", "hardfail", "permerror"):
        ctx.add("AUTH_SPF_FAIL", "medium", "SPF failed", f"spf={spf}", "T1566", 12)
    elif spf == "softfail":
        ctx.add("AUTH_SPF_SOFTFAIL", "medium", "SPF softfail", "spf=softfail: sending host not authorized", "T1566", 8)
    if dkim in ("fail", "permerror"):
        ctx.add("AUTH_DKIM_FAIL", "medium", "DKIM signature failed", f"dkim={dkim}", "T1566", 10)
    elif dkim == "none" and dmarc != "pass":
        ctx.add("AUTH_DKIM_NONE", "low", "Message is not DKIM-signed", "dkim=none", "T1566", 4)
    if not auth:
        ctx.add("AUTH_MISSING", "info", "No authentication results in headers",
                "No Authentication-Results / Received-SPF header; SPF/DKIM/DMARC unknown.", "", 0)
    elif spf == "pass" and dkim == "pass" and dmarc == "pass":
        ctx.add("AUTH_PASS", "info", "SPF, DKIM and DMARC pass",
                "Authentication passes for the sending domain (attackers can pass too on their own domains).", "", -10)

    # 2. From vs Reply-To vs Return-Path.
    reply_to = _safe_header(msg, "Reply-To")
    reply_dom = _domain_of(reply_to)
    ctx.meta["reply_dom"] = reply_dom
    if reply_dom:
        ctx.add_domain(reply_dom)
    if reply_dom and from_dom and registrable(reply_dom) != registrable(from_dom):
        ctx.add("HDR_REPLYTO_MISMATCH", "high", "Reply-To domain differs from From",
                f"From {defang(from_dom)} but replies go to {defang(reply_dom)}", "T1566", 20)
        if reply_dom in _FREEMAIL:
            ctx.add("HDR_REPLYTO_FREEMAIL", "medium", "Replies routed to a free-mail account",
                    f"Reply-To is {defang(reply_dom)}", "T1656", 8)
    return_path = _safe_header(msg, "Return-Path")
    rp_dom = _domain_of(return_path if "<" in return_path else f"<{return_path.strip('<> ')}>")
    if rp_dom and from_dom and registrable(rp_dom) != registrable(from_dom):
        ctx.add("HDR_RETURNPATH_MISMATCH", "low", "Return-Path domain differs from From",
                f"Envelope sender {defang(rp_dom)} vs From {defang(from_dom)}", "T1566", 5)

    # 3. Display-name impersonation.
    disp = display or ""
    m = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", disp)
    if m and from_dom and registrable(m.group(1).lower()) != registrable(from_dom):
        ctx.add("DISPLAY_NAME_ADDR_SPOOF", "high", "Display name contains another domain's address",
                f"Display name shows {_defang_sender(m.group(0))}, real sender domain {defang(from_dom)}", "T1656", 25)
    disp_low = disp.lower()
    for word, brand in _BRAND_NAMES.items():
        if re.search(r"(?<![a-z])" + re.escape(word) + r"(?![a-z])", disp_low) and from_dom:
            if registrable(from_dom) not in BRANDS[brand] and registrable(from_dom) not in _ALL_BRAND_DOMAINS:
                ctx.add("DISPLAY_NAME_BRAND", "high", f"Display name impersonates {word.title()}",
                        f'"{disp}" sent from {defang(from_dom)}, not a {word.title()} domain', "T1656", 22)
                break
    exec_match = _EXEC_WORDS.search(disp)
    if exec_match and from_dom:
        if from_dom in _FREEMAIL:
            ctx.add("DISPLAY_NAME_EXEC_FREEMAIL", "high", "Executive/role display name on a free-mail account",
                    f'"{disp}" uses {defang(from_dom)}', "T1656", 22)
        elif reply_dom and registrable(reply_dom) != registrable(from_dom):
            ctx.add("DISPLAY_NAME_EXEC_REPLYTO", "medium", "Executive/role display name with diverted replies",
                    f'"{disp}" replies go to {defang(reply_dom)}', "T1656", 12)

    # Sender domain lookalikes are checked with everything else in _check_domains.
    for dom in (from_dom, reply_dom, rp_dom):
        if dom:
            _lookalike(dom, ctx, where="sender")


def _walk_parts(msg: Message, ctx: _Ctx) -> None:
    try:
        parts = list(msg.walk())
    except Exception:
        parts = [msg]
    for part in parts:
        try:
            ctype = (part.get_content_type() or "text/plain").lower()
        except Exception:
            ctype = "application/octet-stream"
        if part.is_multipart() or ctype == "message/rfc822":
            continue
        try:
            filename = part.get_filename() or ""
            filename = str(make_header(decode_header(filename))) if filename else ""
        except Exception:
            filename = ""
        disposition = (part.get("Content-Disposition") or "").lower()
        is_attachment = bool(filename) or disposition.startswith("attachment") or not ctype.startswith(("text/", "multipart/"))
        data = _decode_payload(part)
        if is_attachment:
            _attachment(filename or "(unnamed)", ctype, data, ctx)
            continue
        body = _to_text(data, part)
        if ctype == "text/html":
            ctx.body_html.append(body)
            _ingest_html(body, ctx)
        else:
            ctx.texts.append(body)
            for url in _URL_RE.findall(refang(body)):
                ctx.add_url(url)


def _ingest_html(html: str, ctx: _Ctx) -> None:
    scan = _scan_html(html)
    ctx.texts.append(" ".join(" ".join(scan.text).split()))
    for link in scan.links:
        ctx.add_url(link)
    for url in _URL_RE.findall(refang(" ".join(scan.outside))):
        ctx.add_url(url)
    for m in _DATA_URI_RE.findall(html):
        ctx.add_url(m)
    ctx.anchors.extend(scan.anchors)
    ctx.forms.extend(f for f in scan.forms if f.get("action") or f.get("password"))


def _attachment(name: str, ctype: str, data: bytes, ctx: _Ctx) -> None:
    sha = hashlib.sha256(data).hexdigest()
    lower = name.lower().strip()
    exts = re.findall(r"\.[a-z0-9]{1,6}", lower)
    ext = exts[-1] if exts else ""
    risky = False
    mitre = "T1566.001"

    def flag(rule, sev, title, evidence, weight):
        nonlocal risky
        risky = True
        ctx.add(rule, sev, title, evidence, mitre, weight)

    if ext in _EXEC_EXT or ext in _DISK_EXT:
        flag("ATT_EXECUTABLE", "critical", "Executable or disk-image attachment", f"{name} ({ext})", 45)
    elif ext in _HTML_EXT:
        flag("ATT_HTML", "high", "HTML/SVG attachment (HTML smuggling / local credential page)", name, 30)
    elif ext in _MACRO_EXT:
        flag("ATT_MACRO", "high", "Macro-enabled Office attachment", name, 30)
    elif ext in _ARCHIVE_EXT:
        flag("ATT_ARCHIVE", "medium", "Archive attachment", name, 10)
    if len(exts) >= 2 and exts[-2] in _DECOY_EXT and ext not in _DECOY_EXT:
        flag("ATT_DOUBLE_EXT", "high", "Double file extension", f"{name} hides {ext} behind {exts[-2]}", 25)
    if ext in _EXT_MIME and ctype not in _EXT_MIME[ext] and ctype not in ("application/octet-stream",):
        flag("ATT_TYPE_MISMATCH", "medium", "Content-Type does not match extension", f"{name} declared as {ctype}", 10)
    if ext == ".zip" and data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                inner = [n for n in zf.namelist()[:200]]
            bad = [n for n in inner if re.search(r"\.[a-z0-9]{1,6}$", n.lower())
                   and re.search(r"\.[a-z0-9]{1,6}$", n.lower()).group(0) in (_EXEC_EXT | _DISK_EXT | _HTML_EXT | _MACRO_EXT)]
            if bad:
                flag("ATT_ARCHIVE_PAYLOAD", "critical", "Archive contains a risky file", f"{name}: {', '.join(bad[:3])}", 40)
        except Exception:
            pass
    if ext in _HTML_EXT or ctype == "text/html":
        body = _to_text(data)
        before = len(ctx.forms)
        _ingest_html(body, ctx)
        if re.search(r"\b(atob|unescape|fromCharCode|document\.write)\s*\(", body):
            flag("ATT_HTML_OBFUSCATED_JS", "high", "Attachment runs obfuscated JavaScript", name, 20)
        try:
            from bluedesk.skills.phish_rules import check_attachment
            if check_attachment(name, ext, data, ctx):
                risky = True
        except Exception:
            pass
        if len(ctx.forms) > before:
            risky = True
    ctx.attachments.append({"name": name, "content_type": ctype, "size": len(data), "sha256": sha, "risky": risky})


def _check_urls(ctx: _Ctx) -> None:
    for url in ctx.urls:
        if url.rstrip("/") in _LOCAL_BAD:
            ctx.add("LOCAL_IOC", "critical", "URL matches the local known-bad IOC set",
                    f"{defang(url)} (Google Safe Browsing test phishing page, local IOC list)", "T1566.002", 75)
        try:
            parsed = urllib.parse.urlsplit(url)
            host = (parsed.hostname or "").lower()
        except ValueError:
            continue
        if not host:
            continue
        if _is_ip(host):
            ctx.add("URL_IP_HOST", "high", "Link points to a raw IP address", defang(url), "T1566.002", 20)
        if "@" in (parsed.netloc or ""):
            ctx.add("URL_USERINFO", "high", "'@' in URL hides the real host", defang(url), "T1566.002", 20)
        if host in _SHORTENERS:
            ctx.add("URL_SHORTENER", "medium", "URL shortener hides the destination", defang(url), "T1566.002", 10)
        tld = host.rsplit(".", 1)[-1]
        if tld in _SUSPICIOUS_TLDS:
            ctx.add("URL_SUSPICIOUS_TLD", "medium", f"High-abuse TLD .{tld}", defang(url), "T1566.002", 8)
        if len(url) > 250 or url.count("%") > 15 or host.count(".") >= 5:
            ctx.add("URL_OBFUSCATED", "low", "Very long or heavily encoded URL", defang(url[:120]), "T1566.002", 3)
    # Anchor text shows one domain, href goes to another.
    for href, text in ctx.anchors:
        target, _w = unwrap_url(refang(href))
        shown = refang(text.strip())
        if not re.match(r"^(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/:?#]\S*)?$", shown, re.I):
            continue
        shown_host, real_host = _host(shown), _host(target)
        if shown_host and real_host and registrable(shown_host) != registrable(real_host):
            ctx.add("URL_ANCHOR_MISMATCH", "high", "Link text shows a different domain than the real link",
                    f"text {defang(shown_host)} -> href {defang(real_host)}", "T1566.002", 25)


def _check_forms(ctx: _Ctx) -> None:
    sender_reg = registrable(ctx.sender_domain) if ctx.sender_domain else ""
    for form in ctx.forms:
        action = refang(form.get("action", ""))
        host = _host(action) if re.match(r"^https?://", action, re.I) else ""
        if form.get("password"):
            ctx.add("FORM_PASSWORD", "high", "Embedded form asks for a password",
                    f"form posts to {defang(action) or '(same page)'}", "T1056.003", 25)
        if host and registrable(host) != sender_reg:
            ctx.add("FORM_OFFDOMAIN", "high", "Form submits data to an outside domain",
                    f"action={defang(action)}", "T1598", 20)


def _check_domains(ctx: _Ctx) -> None:
    for dom in list(ctx.domains):
        _lookalike(dom, ctx, where="link")


def _lookalike(host: str, ctx: _Ctx, where: str) -> None:
    host = host.lower().strip(".")
    if not host or host in ctx.checked_domains or _is_ip(host):
        return
    ctx.checked_domains.add(host)
    reg = registrable(host)
    if reg in _ALL_BRAND_DOMAINS:
        return
    if "xn--" in host:
        ctx.add("DOMAIN_PUNYCODE", "high", "Punycode / IDN domain (possible homograph)",
                f"{defang(host)} renders as {_decode_idn(host)}", "T1583.001", 20)
    shown = _decode_idn(host)
    reg_label = registrable(shown).split(".")[0]
    sub = shown[: -len(registrable(shown))].strip(".") if len(shown) > len(registrable(shown)) else ""
    tokens = [t for t in re.split(r"[.\-_]", reg_label) if t]
    sub_tokens = [t for t in re.split(r"[.\-_]", sub) if t]
    label = "sender" if where == "sender" else "link"

    for brand in BRANDS:
        hit = None
        for tok in tokens + [reg_label.replace("-", "")]:
            norm = _normalize_label(tok)
            if tok == brand:
                hit = ("DOMAIN_BRAND_TOKEN", "high", f"Brand name '{brand}' inside a non-{brand} domain", 22)
            elif norm == brand:
                hit = ("DOMAIN_LOOKALIKE", "high", f"Homoglyph lookalike of {brand}", 30)
            elif (len(brand) >= 6 and len(tok) >= 4 and norm[:1] == brand[:1]
                  and _levenshtein(norm, brand) <= _max_distance(brand)):
                hit = ("DOMAIN_LOOKALIKE", "high",
                       f"Typosquat of {brand} (edit distance {_levenshtein(norm, brand)})", 30)
            elif len(brand) >= 6 and brand in norm and norm != brand:
                hit = hit or ("DOMAIN_BRAND_TOKEN", "medium", f"Brand '{brand}' embedded in domain", 15)
            if hit and hit[0] == "DOMAIN_LOOKALIKE":
                break
        if not hit:
            for tok in sub_tokens:
                if _normalize_label(tok) == brand:
                    hit = ("DOMAIN_BRAND_SUBDOMAIN", "high", f"Brand '{brand}' used as a subdomain", 22)
                    break
        if hit:
            rule, sev, title, weight = hit
            ctx.add(rule, sev, title, f"{label} domain {defang(host)}", "T1583.001", weight)
            return


def _lure(text: str, ctx: _Ctx, has_links: bool) -> dict:
    text = " ".join((text or "").split())[:200_000]
    result: dict[str, dict] = {}
    for cat, entries in _LEX_RE.items():
        score = 0
        phrases = []
        for phrase, weight, rx in entries:
            if rx.search(text):
                score += weight
                phrases.append(phrase)
        result[cat] = {"score": min(score, 10), "phrases": phrases[:6]}
    s = {k: v["score"] for k, v in result.items()}
    pressure = s["urgency"] + s["fear"]
    if s["credential"] >= 3 and pressure >= 3:
        ctx.add("LURE_CREDENTIAL", "high", "Credential-harvest lure language",
                "asks to sign in/verify under time pressure: " + ", ".join(result["credential"]["phrases"][:3]),
                "T1566.002" if has_links else "T1598", 20)
    if s["financial"] >= 4 and (s["authority"] + s["secrecy"] + s["urgency"]) >= 3:
        ctx.add("LURE_BEC_PAYMENT", "high", "Business email compromise / payment-fraud language",
                ", ".join(result["financial"]["phrases"][:3] + result["secrecy"]["phrases"][:2]), "T1656", 25)
    if pressure >= 5:
        ctx.add("LURE_PRESSURE", "medium", "Urgency and fear pressure tactics",
                ", ".join((result["urgency"]["phrases"] + result["fear"]["phrases"])[:4]), "", 10)
    if s["secrecy"] >= 4:
        ctx.add("LURE_SECRECY", "medium", "Secrecy / out-of-band request (BEC pattern)",
                ", ".join(result["secrecy"]["phrases"][:3]), "T1656", 8)
    if s["reward"] >= 4:
        ctx.add("LURE_REWARD", "medium", "Prize / reward bait", ", ".join(result["reward"]["phrases"][:3]), "", 8)
    return result


# --------------------------------------------------------------------------- formatting

def _what_it_is(report: PhishReport) -> str:
    """Plain words for a non-expert: what kind of message this is and whether to trust it."""
    ids = {f.rule_id for f in report.findings}
    if report.verdict == "clean":
        return "We found no signs of phishing in this message. Treat it as normal mail and stay careful with links."
    brand = ""
    for f in report.findings:
        m = re.search(r"impersonates ([A-Za-z0-9 ]+)$", f.title) or re.search(r"Brand name '([^']+)'", f.title)
        if m:
            brand = m.group(1).strip().title()
            break
    imp = f" that impersonates {brand}" if brand else ""
    label = report.classification or ""
    if "PAYROLL_FRAUD" in ids:
        kind, act = (f"a payroll-diversion email{imp}",
                     "Do not change any direct-deposit or bank details. Confirm with the employee by phone or in person.")
    elif label == "Callback phishing":
        kind, act = (f"a callback-phishing email{imp}",
                     "Do not call the phone number in it. Scammers on that line ask for remote access or payment.")
    elif ids & {"LURE_BEC_PAYMENT", "DISPLAY_NAME_EXEC_FREEMAIL", "BANK_DETAIL_CHANGE", "VIP_IMPERSONATION_URGENT"}:
        kind, act = (f"a payment-fraud email{imp}",
                     "Do not pay, buy gift cards or reply. Confirm the request by phone with the real person.")
    elif label == "Malware delivery":
        kind, act = f"a malware-delivery email{imp}", "Do not open the attachment or click any link."
    elif any(a.get("risky") for a in report.attachments):
        kind, act = f"a phishing email with a dangerous attachment{imp}", "Do not open the attachment or click any link."
    elif ids & {"LURE_CREDENTIAL", "FORM_PASSWORD", "DOMAIN_LOOKALIKE"} or label == "Credential phishing":
        kind, act = f"a credential-phishing email{imp}", "Do not click the link, enter a password or reply."
    elif label == "Spam":
        kind, act = "unwanted bulk mail with some phishing traits", "Do not click links or reply."
    else:
        kind, act = f"a phishing email{imp}", "Do not click links, open attachments or reply."
    if report.verdict == "suspicious":
        return f"This looks like {kind}. The evidence is not conclusive. {act}"
    return f"This is {kind}. {act}"


def _finding_line(f: Finding) -> str:
    evidence = f.evidence.strip().rstrip(".")
    mitre = f" (MITRE {f.mitre})" if f.mitre else ""
    return f"- {f.title}: {evidence}{mitre}" if evidence else f"- {f.title}{mitre}"


def _footer(report: PhishReport) -> str:
    parts = ["header forensics", "link and domain analysis", "lure analysis"]
    if report.attachments:
        parts.append("attachment hashing")
    if report.enrichment:
        m = re.search(r"against (.+)$", report.enrichment[0])
        parts.append(m.group(1) if m and "local IOC" not in m.group(1) else "Threat Intel Agent")
    return "Checked by: " + ", ".join(parts) + "."


def format_report(report: PhishReport, detail: str = "full") -> str:
    """Chat-friendly Markdown. URLs and domains are defanged. Capped near 3500 chars."""
    subject = _defang_text(report.subject) or _defang_sender(report.sender)
    if subject:
        target = f"\"{subject[:80]}\""
    elif report.urls or report.domains:
        target = f"`{defang(report.urls[0] if report.urls else report.domains[0])[:100]}`"
    else:
        target = "the pasted text"
    head = f"**{AGENT}: {report.verdict.upper()} ({report.score}/100)** for {target}"
    real = [f for f in report.findings if f.severity != "info"] or report.findings
    actions = _actions(report)
    short = detail == "short"

    lines = [head, "", _what_it_is(report)]
    if real:
        lines += ["", "**What we found**"]
        lines += [_finding_line(f) for f in real[: 3 if short else 5]]
    lines += ["", "**What to do now**"]
    lines += [f"{i}. {a}" for i, a in enumerate(actions[: 2 if short else 4], 1)]

    if not short:
        lines += ["", "**Details**"]
        if report.classification:
            lines.append(f"- Classification: {report.classification}")
        if report.mitre:
            from bluedesk.skills.phish_rules import mitre_line
            lines.append(f"- MITRE ATT&CK: {mitre_line(report.mitre)}")
        lines.append(f"- Sender: `{_defang_sender(report.sender) or 'n/a'}`")
        if report.auth:
            lines.append("- Authentication: " + ", ".join(
                f"{k.upper()} {report.auth.get(k, 'n/a')}" for k in ("spf", "dkim", "dmarc")))
        else:
            lines.append("- Authentication: no SPF, DKIM or DMARC results"
                         + ("" if report.input_kind == "eml" else " (input is not a full email)"))
        if report.hops or report.origin_ip:
            hop = f"{report.hops} Received hop" + ("" if report.hops == 1 else "s")
            lines.append(f"- Delivery path: {hop}" + (
                f", originating IP `{report.origin_ip.replace('.', '[.]')}`" if report.origin_ip else ""))
        numbers = (report.extra or {}).get("callback_numbers") or []
        if numbers:
            lines.append("- Callback number(s), do not call: " + ", ".join(f"`{n}`" for n in numbers))
        lines += [_finding_line(f) for f in real[5:7]]
        if report.urls:
            shown = [_defang_url(u) for u in report.urls[:8]]
            lines.append("- URLs (defanged): " + ", ".join(
                f"`{s if len(s) <= 100 else s[:97] + '...'}`" for s in shown)
                + (f", and {len(report.urls) - 8} more" if len(report.urls) > 8 else ""))
        elif report.domains:
            lines.append("- Domains (defanged): " + ", ".join(f"`{defang(d)}`" for d in report.domains[:5]))
        for att in report.attachments[:3]:
            tag = ", RISKY" if att.get("risky") else ""
            lines.append(f"- Attachment: `{att['name']}` ({att['content_type']}{tag}, {att['size']} bytes), "
                         f"sha256 `{att['sha256']}`")
        if len(report.attachments) > 3:
            lines.append(f"- And {len(report.attachments) - 3} more attachment(s)")
        lure_hits = {k: v for k, v in (report.lure or {}).items() if v.get("score")}
        if lure_hits:
            top = sorted(lure_hits.items(), key=lambda kv: -kv[1]["score"])[:3]
            lines.append("- Lure analysis, lexicon-based NLP: " + "; ".join(
                f"{cat} {val['score']}/10 (" + ", ".join(f'"{p}"' for p in val["phrases"][:2]) + ")" for cat, val in top))
        if report.enrichment:
            lines.append("- Threat intel enrichment:")
            lines += [f"  - {line}" for line in report.enrichment[:4]]
        if len(actions) > 4:
            lines.append("- Also: " + " ".join(actions[4:]))

    lines += ["", _footer(report)]
    return _cap("\n".join(lines))


def _actions(report: PhishReport) -> list[str]:
    """SOC playbook steps, tailored to the attack type (classification)."""
    ids = {f.rule_id for f in report.findings}
    from_dom = _domain_of(report.sender)
    if report.verdict == "clean":
        return ["No action needed. Report anything unexpected from this sender."]
    label = report.classification or ""
    if from_dom in _FREEMAIL:
        _n, addr = parseaddr(report.sender)
        block = f"Block the sender address `{_defang_sender(addr)}`. It is free mail, so do not block the whole domain."
    elif from_dom:
        block = f"Block the sender domain `{defang(registrable(from_dom))}` at the mail gateway."
    else:
        block = ""
    purge = "Purge this message from all mailboxes. Search by sender and subject."
    reset = ("If anyone clicked or typed a password, reset password, revoke sessions and re-check MFA. "
             "Review their sign-in logs for new IPs or countries.")
    risky_att = [a for a in report.attachments if a.get("risky")]
    acts: list[str] = []
    if label.startswith("BEC"):
        if ids & {"PAYROLL_FRAUD", "BANK_DETAIL_CHANGE"}:
            acts.append("Do not change any payroll or bank details and do not reply. Verify the change by phone "
                        "with the real person, using a number you already have on file.")
        else:
            acts.append("Do not reply. Verify any payment or gift-card request by phone with the real person, "
                        "using a number you already know.")
        acts += [x for x in (block, purge) if x]
        acts.append("Ask finance and HR whether anything was already paid or changed. If money moved, call the "
                    "bank's fraud line now to recall it.")
    elif label == "Callback phishing":
        numbers = (report.extra or {}).get("callback_numbers") or []
        num = f" ({', '.join(numbers[:2])})" if numbers else ""
        acts.append(f"Do not call the number in the message{num}. Contact the vendor only through a number from "
                    "their official site or your own records.")
        acts += [x for x in (block, purge) if x]
        acts.append("Warn the help desk: these call centers push remote-access tools. If anyone called, check "
                    "their device for new remote-access software and reset their password.")
    elif label == "Malware delivery":
        acts.append("Quarantine the message and do not open the attachment.")
        if risky_att:
            acts.append(f"Hunt by SHA-256 `{risky_att[0]['sha256'][:16]}...` (full hash in Details) in EDR and mail "
                        "logs, and block it on endpoints.")
        acts += [x for x in (purge, block) if x]
        acts.append("If anyone opened it, isolate the host and collect EDR telemetry before cleanup.")
    else:
        acts += [x for x in (block, purge) if x]
        if report.urls:
            acts.append("Block the linked URLs and domains at the web proxy and DNS filter.")
        if risky_att:
            acts.append("Block the attachment SHA-256 on endpoints. Check EDR for anyone who opened it.")
        if ids & {"LURE_CREDENTIAL", "FORM_PASSWORD", "DOMAIN_LOOKALIKE", "LOCAL_IOC"} or report.urls:
            acts.append(reset)
        if ids & {"LURE_BEC_PAYMENT", "DISPLAY_NAME_EXEC_FREEMAIL", "LURE_SECRECY"}:
            acts.append("Verify any payment or gift-card request by phone with the real person. Never verify by reply.")
    acts.append("Report it to the sending host's abuse contact and to `reportphishing@apwg.org`.")
    if report.verdict == "suspicious":
        acts.insert(0, "Quarantine the message until an analyst reviews it.")
    return acts


def _cap(text: str) -> str:
    if len(text) <= MAX_CHARS:
        return text
    return text[: MAX_CHARS - 15].rstrip() + "\n...(truncated)"
