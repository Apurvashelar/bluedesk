"""Bulk triage for the Threat Intel Agent: paste a log excerpt or alert, get a ranked indicator table.

Extraction pattern credits (no code copied): ioc-finder / iocextract style refanging and
regex scanning, with the usual noise filters (private ranges, reserved and documentation
names, file names that look like domains). Enrichment reuses intel_sources.enrich_many, so
every indicator runs on one thread pool under one deadline and VirusTotal stays at 4/min.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse

from bluedesk.skills.intel_sources import (
    HIT,
    NAME,
    NO_KEY,
    SKIPPED,
    IntelReport,
    _shown,
    classify_ioc,
    enrich_many,
)

BULK_BUDGET_S = 14.0
MAX_LIMIT = 15

# ---------------------------------------------------------------- extraction

_REFANG = (
    (re.compile(r"\bh(?:xx|XX|\*\*)p(s?)(?=\[?:)", re.I), r"http\1"),
    (re.compile(r"\bfxp(?=\[?:)", re.I), "ftp"),
    (re.compile(r"\[:\]//|\[://\]"), "://"),
    (re.compile(r"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]", re.I), "."),
    (re.compile(r"[\[\(\{]\s*(?:@|at)\s*[\]\)\}]", re.I), "@"),
)
_DEFANG_MARK = re.compile(r"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]|hxxp", re.I)

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`|]+", re.I)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_HASH = re.compile(r"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])")
_PYPI = re.compile(r"(?<![\w.-])[A-Za-z0-9][A-Za-z0-9._-]*==\d[\w.+!-]*")
_NPM = re.compile(r"(?<![\w@./-])(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*@\d+\.\d+\.\d+[\w.+-]*", re.I)
_EMAIL = re.compile(r"[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}\b", re.I)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
_DOMAIN = re.compile(r"(?<![\w@./-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w-])(?!\.[a-z0-9])", re.I)

# Names that never point at real third-party infrastructure.
_RESERVED_TLDS = {"example", "test", "invalid", "localhost", "local", "internal", "lan", "home", "corp", "intranet", "localdomain"}
_RESERVED_DOMAINS = {"example.com", "example.net", "example.org", "localhost"}
# Bare words that look like domains but are file names in logs and code.
_FILE_EXTS = {
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "json", "py", "pyc", "txt", "log", "yml", "yaml", "xml", "csv", "conf", "cfg",
    "ini", "md", "html", "htm", "php", "exe", "dll", "so", "sh", "ps1", "bat", "java", "rb", "go", "rs", "lock", "toml",
    "env", "pem", "key", "crt", "zip", "gz", "tar", "tgz", "jar", "png", "jpg", "jpeg", "gif", "svg", "pdf", "doc", "docx",
    "xls", "xlsx", "msi", "sql", "db", "bak", "tmp", "map", "css", "scss", "vue", "swift", "kt", "pl", "cs", "cpp", "hpp",
    "lnk", "iso", "img", "vbs", "hta", "dat", "bin", "out", "err", "pid", "sock", "service", "timer",
}
# Bare domains need a common TLD; defanged ones and URL hosts do not.
_COMMON_TLDS = {
    "com", "net", "org", "io", "co", "info", "biz", "xyz", "top", "online", "site", "app", "dev", "me", "us", "uk", "de",
    "fr", "ru", "cn", "su", "tk", "ml", "ga", "cf", "gq", "pw", "cc", "ws", "club", "shop", "store", "live", "icu", "buzz",
    "link", "click", "work", "support", "help", "cloud", "tech", "space", "website", "fun", "pro", "mobi", "name", "ly",
    "gg", "to", "ai", "in", "br", "jp", "kr", "nl", "it", "es", "pl", "ir", "ua", "vn", "tr", "id", "eu", "ca", "au", "ch",
    "se", "no", "at", "be", "cz", "ro", "hu", "gr", "pt", "ar", "mx", "za", "ng", "pk", "bd", "th", "my", "sg", "hk", "tw",
    "kz", "by", "ae", "sa", "il", "today", "network", "digital", "email", "services", "solutions", "zone", "page", "gov",
    "edu", "mil", "int", "asia", "lat", "rest", "bond", "sbs", "cfd", "monster", "quest", "cyou", "vip", "win", "bid",
    "loan", "date", "download", "review", "stream", "racing", "party", "science", "trade", "webcam", "men", "kim", "ovh",
}

_KIND_PRIORITY = {"url": 0, "sha256": 1, "sha1": 1, "md5": 1, "ipv4": 2, "ipv6": 2, "domain": 3, "cve": 4, "npm": 5, "pypi": 5}


def _refang_text(text: str) -> str:
    out = text or ""
    for pattern, repl in _REFANG:
        out = pattern.sub(repl, out)
    return out


def _host_noise(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return True
    try:
        return not ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        pass
    labels = host.split(".")
    if labels[-1] in _RESERVED_TLDS:
        return True
    return any(host == d or host.endswith("." + d) for d in _RESERVED_DOMAINS)


def _noise_reason(kind: str, value: str, defanged: bool, url_hosts: set[str]) -> str:
    if kind in ("ipv4", "ipv6"):
        return "private or reserved address" if _host_noise(value) else ""
    if kind == "url":
        host = urllib.parse.urlsplit(value).hostname or ""
        return "private or reserved host" if _host_noise(host) else ""
    if kind == "domain":
        if _host_noise(value):
            return "reserved or example name"
        if value in url_hosts:
            return "host of a listed URL"
        if defanged:
            return ""
        tld = value.rsplit(".", 1)[-1]
        if tld in _FILE_EXTS or tld not in _COMMON_TLDS:
            return "looks like a file name or a word"
    return ""


def extract_indicators(text: str, limit: int = 8) -> tuple[list[str], list[str]]:
    """Return (indicators to enrich, ignored noise), both normalised and deduped. Indicators are ordered
    by kind priority (URLs and hashes first, so they get the scarce VirusTotal quota), then by position."""
    original = text or ""
    lowered_original = original.lower()
    clean = _refang_text(original)
    found: list[tuple[int, int, str, str]] = []  # (priority, position, kind, value)
    taken: list[tuple[int, int]] = []

    def overlaps(span: tuple[int, int]) -> bool:
        return any(span[0] < end and start < span[1] for start, end in taken)

    def collect(pattern: re.Pattern, allow_overlap: bool = False) -> None:
        for match in pattern.finditer(clean):
            span = match.span()
            if not allow_overlap and overlaps(span):
                continue
            raw = match.group(0).rstrip(".,;:!?)]}'\"")
            kind, value = classify_ioc(raw)
            if kind == "unknown":
                continue
            taken.append(span)
            found.append((_KIND_PRIORITY.get(kind, 9), span[0], kind, value))

    collect(_URL)
    collect(_CVE)
    collect(_HASH)
    collect(_PYPI)
    collect(_NPM)
    for match in _EMAIL.finditer(clean):  # emails are usually people, not indicators; mask them
        if not overlaps(match.span()):
            taken.append(match.span())
    collect(_IPV4)
    for match in _IPV6.finditer(clean):
        if match.group(0).count(":") >= 2 and not overlaps(match.span()):
            kind, value = classify_ioc(match.group(0))
            if kind == "ipv6" and ("::" in match.group(0) or match.group(0).count(":") == 7):
                taken.append(match.span())
                found.append((_KIND_PRIORITY[kind], match.start(), kind, value))
    collect(_DOMAIN)

    url_hosts = {(urllib.parse.urlsplit(v).hostname or "") for _p, _s, k, v in found if k == "url"}
    keep: list[tuple[int, int, str, str]] = []
    ignored: list[str] = []
    seen: set[tuple[str, str]] = set()
    for priority, position, kind, value in sorted(found, key=lambda item: item[1]):
        if (kind, value) in seen:
            continue
        seen.add((kind, value))
        defanged = kind == "domain" and bool(_DEFANG_MARK.search(lowered_original)) and (
            value.replace(".", "[.]") in lowered_original or value.replace(".", "(.)") in lowered_original
            or value.replace(".", "[dot]") in lowered_original)
        reason = _noise_reason(kind, value, defanged, url_hosts)
        if reason:
            if reason != "looks like a file name or a word":
                ignored.append(f"{_shown(kind, value)} ({reason})")
            continue
        keep.append((priority, position, kind, value))
    limit = max(1, min(MAX_LIMIT, int(limit or 8)))
    by_position = keep[:limit]
    dropped = keep[limit:]
    by_position.sort(key=lambda item: (item[0], item[1]))
    if dropped:
        ignored.append(f"{len(dropped)} more indicator(s) over the limit of {limit}")
    return [value for _p, _s, _k, value in by_position], ignored


# ---------------------------------------------------------------- triage table

_RISK = {"malicious": 0, "critical-priority": 0, "suspicious": 1, "high-priority": 1, "medium-priority": 2,
         "unscored": 3, "unknown": 3, "low-priority": 4, "clean": 5}


def _top_source(report: IntelReport) -> str:
    hits = sorted((r for r in report.results if r.status == HIT), key=lambda r: (-r.severity, r.provider != "CISA KEV"))
    pick = hits[0] if hits else next((r for r in report.results if r.called and r.status not in (NO_KEY, SKIPPED)
                                      and r.provider != "Local IOC set"), None)
    if pick is None:
        return "none"
    text = f"{pick.provider}: {pick.detail}" if pick.detail else pick.provider
    return text if len(text) <= 70 else text[:67] + "..."


def _cell(text: str) -> str:
    return text.replace("|", "/").replace("\n", " ")


def _actions(reports: list[IntelReport]) -> list[str]:
    def names(predicate) -> list[str]:
        return [_shown(r.kind, r.ioc) for r in reports if predicate(r)]

    network = ("url", "domain", "ipv4", "ipv6", "email")
    hashes = ("sha256", "sha1", "md5")
    steps = []
    block = names(lambda r: r.kind in network and r.verdict == "malicious")
    if block:
        steps.append("Block at DNS, proxy and firewall: " + ", ".join(f"`{n}`" for n in block) + ".")
    patch_now = names(lambda r: r.kind == "cve" and r.verdict == "critical-priority")
    if patch_now:
        steps.append("Patch first, exploited or likely exploited: " + ", ".join(patch_now) + ".")
    patch_soon = names(lambda r: r.kind == "cve" and r.verdict == "high-priority")
    if patch_soon:
        steps.append("Patch within days: " + ", ".join(patch_soon) + ".")
    packages = names(lambda r: r.kind in ("npm", "pypi") and r.verdict in ("malicious", "suspicious"))
    if packages:
        steps.append("Remove these package versions, pin the last clean release and rotate secrets on hosts that "
                     "installed them: " + ", ".join(f"`{n}`" for n in packages) + ".")
    files = names(lambda r: r.kind in hashes and r.verdict == "malicious")
    if files:
        steps.append("Quarantine hosts holding these files and sweep EDR for the hashes: "
                     + ", ".join(f"`{n[:16]}...`" for n in files) + ".")
    review = names(lambda r: r.kind not in ("cve", "npm", "pypi") and r.verdict == "suspicious")
    if review:
        steps.append("Review before blocking: " + ", ".join(f"`{n}`" for n in review) + ".")
    if block or files:
        steps.append("Search the last 30 days of proxy, DNS and auth logs for the flagged indicators.")
    if not steps:
        steps.append("Nothing here is known-bad. Keep the alert open if the behaviour itself looks wrong; "
                     "absence of evidence is not a clean verdict.")
    return steps


def format_bulk(reports: list[IntelReport], ignored: list[str]) -> str:
    ordered = sorted(reports, key=lambda r: (_RISK.get(r.verdict, 3), -r.score))
    counts: dict[str, int] = {}
    for r in ordered:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    order = ["malicious", "critical-priority", "suspicious", "high-priority", "medium-priority", "low-priority",
             "unscored", "unknown", "clean"]
    tally = ", ".join(f"{counts[v]} {v}" for v in order if counts.get(v))
    lines = [f"**{NAME}: bulk triage of {len(ordered)} indicator{'s' if len(ordered) != 1 else ''}**", "",
             (tally[0].upper() + tally[1:] + ".") if tally else "No indicators found.", "",
             "**What we found**", "",
             "| Indicator | Kind | Verdict | Score | Top source |",
             "|---|---|---|---|---|"]
    for r in ordered:
        lines.append(f"| `{_cell(_shown(r.kind, r.ioc))}` | {r.kind} | {r.verdict.upper()} | {r.score} | "
                     f"{_cell(_top_source(r))} |")
    lines += ["", "**What to do now**"]
    lines += [f"{i}. {step}" for i, step in enumerate(_actions(ordered), 1)]
    details = []
    techniques = sorted({f"{tid} {name}" for r in ordered for tid, name, _why in r.techniques})
    if techniques:
        details.append("- MITRE ATT&CK hints: " + "; ".join(techniques[:5]))
    rate_limited = sum(1 for r in ordered for s in r.results if s.provider == "VirusTotal" and s.status == SKIPPED
                       and "rate" in s.detail)
    if rate_limited:
        details.append(f"- VirusTotal skipped for {rate_limited} indicator(s) by the free-tier limit (4/min); "
                       "skipped is not clean.")
    no_key = sorted({s.provider for r in ordered for s in r.results if s.status == NO_KEY})
    if no_key:
        details.append("- Not configured, so not called: " + ", ".join(no_key))
    if ignored:
        details.append("- Ignored as noise: " + "; ".join(ignored[:8]))
    details.append("- Send `intel <indicator>` for the full evidence, confidence and pivots on any row.")
    lines += ["", "**Details**"] + details
    consulted = sorted({s.provider for r in ordered for s in r.results if s.called and s.status in ("hit", "clean", "not_seen")})
    lines += ["", "Checked by: " + (", ".join(consulted) if consulted else "none") + "."]
    return "\n".join(lines)


def enrich_text(text: str, limit: int = 8) -> str:
    """Extract up to `limit` indicators from free text, enrich them in parallel, return a triage table. Never raises."""
    try:
        indicators, ignored = extract_indicators(text, limit)
        if not indicators:
            note = (" Ignored as noise: " + "; ".join(ignored[:6]) + ".") if ignored else ""
            return (f"**{NAME}: no indicators found**\n\nPaste a log excerpt or alert with IPs, domains, URLs, file "
                    f"hashes, CVE ids or package versions (defanged forms work).{note}")
        reports = enrich_many(indicators, budget_s=BULK_BUDGET_S, max_iocs=len(indicators))
        return format_bulk(reports, ignored)
    except Exception as exc:  # never raise into chat
        return f"**{NAME}: bulk triage failed** ({type(exc).__name__}). Send indicators one at a time with `intel <indicator>`."
