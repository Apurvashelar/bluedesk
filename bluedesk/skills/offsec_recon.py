"""Day-one external recon helpers for the OffSec passive baseline. Pure stdlib.

Everything here works on data the baseline already fetched (the response to
GET /, the TLS handshake facts, the HTTP redirect result), plus three
DNS-over-HTTPS lookups to dns.google for email posture. Nothing here sends a
request to the target host.

Rules are ported from these projects (match logic kept, ids quoted):

- projectdiscovery nuclei-templates, MIT license,
  https://github.com/projectdiscovery/nuclei-templates
  (dns/spf-record-detect, dns/dmarc-detect, http/misconfiguration/mixed-active-content,
  http/misconfiguration/mixed-passive-content, http/misconfiguration/weak-hsts-detect,
  http/miscellaneous/security-txt, http/technologies/tech-detect,
  http/exposures/configs/phpinfo-files, http/misconfiguration/springboot/springboot-env)
- OWASP ZAP passive rule 10040 Secure Pages Include Mixed Content (Apache-2.0),
  https://www.zaproxy.org/docs/alerts/10040/
- hstspreload.org submission requirements, https://hstspreload.org/
- RFC 7208 (SPF), RFC 7489 (DMARC), RFC 9116 (security.txt).
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.parse
import urllib.request

DOH_URL = "https://dns.google/resolve"
DOH_TIMEOUT = 3.0
_TYPES = {"TXT": 16, "MX": 15}

# Hosting platforms whose apex belongs to the platform, not the customer
# (all are in the Public Suffix List private section).
PLATFORM_SUFFIXES = (
    "onrender.com", "herokuapp.com", "vercel.app", "netlify.app", "github.io", "pages.dev",
    "fly.dev", "azurewebsites.net", "appspot.com", "web.app", "firebaseapp.com", "railway.app",
    "workers.dev", "glitch.me", "replit.app", "cloudfront.net", "amplifyapp.com",
)
# Common two-label public suffixes so a.example.co.uk maps to example.co.uk.
_SECOND_LEVEL = frozenset({"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in",
                           "co.jp", "com.br", "co.nz", "com.mx", "co.za", "com.sg", "com.cn"})


# ----------------------------------------------------------------- email posture


def platform_suffix(host: str) -> str:
    host = (host or "").lower().strip(".")
    for suffix in PLATFORM_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return ""


def registrable_domain(host: str) -> str:
    """The domain whose SPF and DMARC protect mail for this host."""
    host = (host or "").lower().strip(".")
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2:
        return host
    suffix = platform_suffix(host)
    if suffix:
        # The customer owns <name>.<platform>; the platform apex is not theirs.
        keep = suffix.count(".") + 2
        return ".".join(labels[-keep:]) if len(labels) >= keep else host
    if ".".join(labels[-2:]) in _SECOND_LEVEL and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _doh(name: str, rtype: str, timeout: float = DOH_TIMEOUT) -> dict | None:
    """One DNS-over-HTTPS query. None on any error (never raises)."""
    try:
        query = urllib.parse.urlencode({"name": name, "type": rtype})
        request = urllib.request.Request(
            f"{DOH_URL}?{query}",
            headers={"Accept": "application/dns-json", "User-Agent": "BlueDesk-OffSec/1.0"},
        )
        with urllib.request.urlopen(request, timeout=max(0.3, min(timeout, DOH_TIMEOUT))) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", "replace"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def answers(data: dict | None, rtype: str) -> list[str] | None:
    """Record data of the asked type. None means the lookup failed (unknown)."""
    if not isinstance(data, dict):
        return None
    status = data.get("Status")
    if status not in (0, 3):  # NOERROR or NXDOMAIN are real answers; SERVFAIL etc. are unknown
        return None
    want = _TYPES.get(rtype)
    out = []
    for item in data.get("Answer") or []:
        if isinstance(item, dict) and item.get("type") == want:
            out.append(_join_txt(str(item.get("data", ""))) if rtype == "TXT" else str(item.get("data", "")))
    return out


def _join_txt(value: str) -> str:
    """TXT data may come split as several quoted chunks: "v=spf1 a" " -all"."""
    chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', value)
    return "".join(chunks) if chunks else value.strip().strip('"')


def lookup_email(domain: str, deadline: float) -> dict:
    """SPF, DMARC and MX for one domain via dns.google, run concurrently. Never raises."""
    queries = {"txt": (domain, "TXT"), "dmarc": (f"_dmarc.{domain}", "TXT"), "mx": (domain, "MX")}
    raw: dict[str, list[str] | None] = {key: None for key in queries}

    def worker(key: str, name: str, rtype: str) -> None:
        left = deadline - time.monotonic()
        if left > 0.3:
            try:
                raw[key] = answers(_doh(name, rtype, min(left, DOH_TIMEOUT)), rtype)
            except Exception:
                raw[key] = None

    threads = [threading.Thread(target=worker, args=(key, *q), daemon=True) for key, q in queries.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    return posture(domain, raw["txt"], raw["dmarc"], raw["mx"])


def posture(domain: str, txt: list[str] | None, dmarc: list[str] | None, mx: list[str] | None) -> dict:
    """Parse lookup results. A value of None means the lookup failed."""
    out: dict = {"domain": domain, "lookups": 3, "known": txt is not None or dmarc is not None or mx is not None}
    if txt is not None:
        spf = [record for record in txt if record.lower().startswith("v=spf1")]
        out["spf"] = spf[0] if spf else ""
        out["spf_count"] = len(spf)
        match = re.search(r"(?:^|\s)([-~?+]?)all\b", spf[0], re.I) if spf else None
        redirect = bool(spf) and re.search(r"(?:^|\s)redirect=\S+", spf[0], re.I)
        out["spf_all"] = ((match.group(1) or "+") + "all") if match else ("redirect" if redirect else ("" if not spf else "none"))
    if dmarc is not None:
        records = [record for record in dmarc if record.lower().replace(" ", "").startswith("v=dmarc1")]
        out["dmarc"] = records[0] if records else ""
        tags = _dmarc_tags(records[0]) if records else {}
        out["dmarc_p"] = tags.get("p", "")
        out["dmarc_sp"] = tags.get("sp", "")
        out["dmarc_rua"] = bool(tags.get("rua"))
    if mx is not None:
        out["mx"] = [value.split()[-1].rstrip(".") for value in mx if value.split()]
    return out


def _dmarc_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()
    return tags


def email_findings(info: dict, host: str) -> list[tuple]:
    """Findings as tuples (id, severity, title, evidence, fix, owasp, cwe, source)."""
    if not info or not info.get("known"):
        return []
    domain = info.get("domain", "")
    platform = platform_suffix(host)
    uses_mail = bool(info.get("mx"))
    found: list[tuple] = []
    src_spf = "nuclei dns/spf-record-detect; RFC 7208"
    src_dmarc = "nuclei dns/dmarc-detect; RFC 7489"
    null_spf = f'{domain}. TXT "v=spf1 -all"'
    if platform:
        # The platform runs DNS for <name>.<platform>; the customer cannot publish SPF or DMARC there.
        missing = [label for key, label in (("spf", "SPF"), ("dmarc", "DMARC")) if key in info and not info[key]]
        if missing:
            found.append(("OS-MAIL-00", "info", f"No {' or '.join(missing)} on platform subdomain {domain}",
                          f"{domain} is DNS managed by {platform}; mail from it has no {'/'.join(missing)} protection.",
                          "Send mail only from your own custom domain, and publish SPF (-all) and DMARC (p=reject) there.",
                          "A05:2021", "CWE-290", "nuclei dns/spf-record-detect, dns/dmarc-detect; RFC 7489"))
        return found
    if "spf" in info:
        spf, qual = info["spf"], info.get("spf_all", "")
        if not spf:
            found.append(("OS-MAIL-01", "medium" if uses_mail else "low", f"No SPF record on {domain}",
                          f"No v=spf1 TXT record at {domain}" + ("; the domain has MX records." if uses_mail else "."),
                          (f'Publish SPF listing your senders, ending in -all, e.g. {domain}. TXT "v=spf1 include:<your mail provider> -all".'
                           if uses_mail else f"This domain sends no mail; publish a null SPF: {null_spf}."),
                          "A05:2021", "CWE-290", src_spf))
        elif info.get("spf_count", 1) > 1:
            found.append(("OS-MAIL-01", "medium", f"Multiple SPF records on {domain}",
                          f"{info['spf_count']} v=spf1 records; receivers treat this as a permerror.",
                          "Merge them into one v=spf1 record ending in -all.", "A05:2021", "CWE-290", src_spf))
        elif qual in ("+all", "?all", "none"):
            sev = "high" if qual == "+all" else "medium"
            found.append(("OS-MAIL-01", sev, f"SPF does not reject other senders ({qual})",
                          f"SPF on {domain}: {spf[:100]}",
                          "End the SPF record with -all (or ~all while DMARC is at quarantine/reject).",
                          "A05:2021", "CWE-290", src_spf))
    if "dmarc" in info:
        policy = info.get("dmarc_p", "")
        if not info["dmarc"] or policy not in ("quarantine", "reject"):
            what = "No DMARC record" if not info["dmarc"] else f"DMARC policy is p={policy or 'missing'}"
            sev = "medium"
            fix = (f'Publish _dmarc.{domain}. TXT "v=DMARC1; p=reject; rua=mailto:dmarc@{domain}" '
                   "(start at p=quarantine if you send mail and watch the reports).")
            found.append(("OS-MAIL-02", sev, f"{what} on {domain}; mail from it can be spoofed",
                          f"_dmarc.{domain}: " + (info["dmarc"][:100] or "no v=DMARC1 TXT record") + ".",
                          fix, "A05:2021", "CWE-290", src_dmarc))
    return found


# ------------------------------------------------------------ response analysis

# nuclei mixed-active-content / mixed-passive-content, ZAP 10040.
_ACTIVE = (
    re.compile(r"""<script[^>]*src=['"](http://[^'">]+)['"]""", re.I),
    re.compile(r"""<iframe[^>]*src=['"](http://[^'">]+)['"]""", re.I),
    re.compile(r"""<object[^>]*data=['"](http://[^'">]+)['"]""", re.I),
    re.compile(r"""<link[^>]*rel=['"]?stylesheet[^>]*href=['"](http://[^'">]+)['"]""", re.I),
    re.compile(r"""<form[^>]*action=['"](http://[^'">]+)['"]""", re.I),
)
_PASSIVE = (
    re.compile(r"""<(?:img|audio|video|source)[^>]*src=['"](http://[^'">]+)['"]""", re.I),
)
_COMMENTED = re.compile(r"<!--.*?-->", re.S)


def mixed_content(body: bytes, https: bool) -> tuple[list[str], list[str]]:
    """(active, passive) http:// URLs loaded by an https page."""
    if not https or not body:
        return [], []
    text = _COMMENTED.sub("", body.decode("utf-8", "replace"))
    active = sorted({m.group(1)[:80] for rx in _ACTIVE for m in rx.finditer(text)})
    passive = sorted({m.group(1)[:80] for rx in _PASSIVE for m in rx.finditer(text)})
    return active, passive


def mixed_findings(body: bytes, https: bool) -> list[tuple]:
    active, passive = mixed_content(body, https)
    found = []
    if active:
        found.append(("OS-MIX-01", "medium", "HTTPS page loads scripts or frames over HTTP",
                      f"{len(active)} active http:// resources, e.g. {active[0]}",
                      "Load every script, stylesheet and frame over https://, and add CSP upgrade-insecure-requests.",
                      "A02:2021", "CWE-311",
                      "ZAP passive rule 10040 Secure Pages Include Mixed Content; nuclei http/misconfiguration/mixed-active-content"))
    if passive:
        found.append(("OS-MIX-02", "low", "HTTPS page loads images or media over HTTP",
                      f"{len(passive)} passive http:// resources, e.g. {passive[0]}",
                      "Serve images and media over https://.", "A02:2021", "CWE-311",
                      "ZAP passive rule 10040 Secure Pages Include Mixed Content; nuclei http/misconfiguration/mixed-passive-content"))
    return found


def hsts_preload(value: str, redirect: bool | None) -> tuple[bool, list[str]]:
    """hstspreload.org requirements. Returns (ready, missing items)."""
    if not value:
        return False, ["no HSTS header"]
    lowered = value.lower()
    match = re.search(r"max-age\s*=\s*\"?(\d+)", lowered)
    missing = []
    if not match or int(match.group(1)) < 31536000:
        missing.append("max-age of at least 31536000")
    if "includesubdomains" not in lowered:
        missing.append("includeSubDomains")
    if not re.search(r"(^|;)\s*preload\s*(;|$)", lowered):
        missing.append("preload")
    if redirect is False:
        missing.append("HTTP to HTTPS redirect")
    return not missing, missing


# nuclei http/technologies/tech-detect (Wappalyzer-style markers), reduced to common stacks.
_HTML_MARKERS = (
    ("Next.js", re.compile(rb"__NEXT_DATA__|/_next/static/")),
    ("Nuxt", re.compile(rb"__NUXT__|/_nuxt/")),
    ("React", re.compile(rb"data-reactroot|react-dom|__REACT_DEVTOOLS")),
    ("Angular", re.compile(rb"ng-version=|ng-app")),
    ("Vue.js", re.compile(rb"data-v-[0-9a-f]{6,}|__vue__|vue(?:\.runtime)?(?:\.min)?\.js")),
    ("Svelte", re.compile(rb"svelte-[a-z0-9]{5,}|__sveltekit")),
    ("Vite", re.compile(rb"/@vite/client|/assets/index-[A-Za-z0-9_-]{6,}\.(?:js|css)")),
    ("WordPress", re.compile(rb"/wp-content/|/wp-includes/")),
    ("Drupal", re.compile(rb"Drupal\.settings|/sites/default/files/")),
    ("Shopify", re.compile(rb"cdn\.shopify\.com")),
    ("Gatsby", re.compile(rb"___gatsby")),
    ("jQuery", re.compile(rb"jquery(?:-[0-9.]+)?(?:\.min)?\.js")),
    ("Bootstrap", re.compile(rb"bootstrap(?:\.min)?\.(?:css|js)")),
)
_COOKIE_MARKERS = (
    ("Express (connect.sid)", "connect.sid"), ("PHP", "phpsessid"), ("Java servlet", "jsessionid"),
    ("Laravel", "laravel_session"), ("Django", "csrftoken"), ("ASP.NET", "asp.net_sessionid"),
    ("Rails", "_session_id"),
)
_HEADER_MARKERS = (
    ("Cloudflare", "cf-ray"), ("Render", "x-render-origin-server"), ("Vercel", "x-vercel-id"),
    ("Netlify", "x-nf-request-id"), ("Fastly", "x-served-by"), ("Amazon CloudFront", "x-amz-cf-id"),
    ("Heroku", "via:vegur"), ("Next.js", "x-nextjs-cache"), ("Next.js", "x-powered-by:next.js"),
)


def fingerprint(headers: list[tuple[str, str]], body: bytes) -> list[str]:
    """Technology markers seen in headers, cookie names and HTML. Values are not secrets."""
    seen: list[str] = []

    def add(name: str) -> None:
        if name and name not in seen:
            seen.append(name)

    lower = [(key.lower(), value) for key, value in headers or []]
    for key, value in lower:
        if key == "server" and value.strip():
            add(f"Server: {value.strip()[:40]}")
        elif key == "x-powered-by" and value.strip():
            add(f"X-Powered-By: {value.strip()[:40]}")
        elif key == "via" and value.strip():
            add(f"Via: {value.strip()[:40]}")
    flat = {f"{key}:{value.lower()}" for key, value in lower} | {key for key, _v in lower}
    for name, marker in _HEADER_MARKERS:
        if any(item.startswith(marker) for item in flat):
            add(name)
    cookies = " ".join(value.split("=", 1)[0].strip().lower() for key, value in lower if key == "set-cookie")
    for name, marker in _COOKIE_MARKERS:
        if marker in cookies.split():
            add(name)
    head = body[:65536] if body else b""
    generator = re.search(rb"""<meta[^>]+name=['"]generator['"][^>]+content=['"]([^'"]{1,40})""", head, re.I)
    if generator:
        add("Generator: " + generator.group(1).decode("utf-8", "replace"))
    for name, rx in _HTML_MARKERS:
        if rx.search(head):
            add(name)
    return seen[:10]


# ------------------------------------------------------------------ exposures


def security_txt(body: bytes, now: float | None = None) -> dict:
    """RFC 9116 fields (nuclei http/miscellaneous/security-txt)."""
    text = body.decode("utf-8", "replace") if body else ""
    out = {"contact": bool(re.search(r"(?im)^\s*contact\s*:\s*\S", text)), "expires": "", "expired": False}
    match = re.search(r"(?im)^\s*expires\s*:\s*(\S+)", text)
    if match:
        out["expires"] = match.group(1)[:30]
        try:
            stamp = time.mktime(time.strptime(match.group(1)[:19], "%Y-%m-%dT%H:%M:%S"))
            out["expired"] = stamp < (now if now is not None else time.time())
        except Exception:
            pass
    out["signed"] = "-----BEGIN PGP SIGNED MESSAGE-----" in text
    return out


def robots_disallow(body: bytes) -> list[str]:
    paths = []
    for match in re.finditer(rb"(?im)^\s*disallow\s*:\s*(\S*)", body or b""):
        value = match.group(1).decode("utf-8", "replace")[:80]
        if value and value not in paths:
            paths.append(value)
    return paths


def phpinfo_hit(body: bytes) -> str | None:
    """nuclei http/exposures/configs/phpinfo-files: 'PHP Extension' AND 'PHP Version'."""
    if b"PHP Extension" in body and b"PHP Version" in body:
        match = re.search(rb'>PHP Version </td><td class="v">([0-9.]+)', body)
        return match.group(1).decode() if match else ""
    return None


def springboot_env_hit(body: bytes, content_type: str) -> bool:
    """nuclei http/misconfiguration/springboot/springboot-env: all three matchers."""
    kind = (content_type or "").lower()
    return (
        (b"applicationConfig" in body or b"activeProfiles" in body)
        and (b"server.port" in body or b"local.server.port" in body)
        and ("application/json" in kind or "application/vnd.spring-boot.actuator" in kind)
    )
