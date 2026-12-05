"""Multi-source IOC enrichment for the BlueDesk Threat Intel Agent.

Design credits (patterns only, no code copied):
- IntelOwl (intelowlproject/IntelOwl): one "analyzer" per provider, fanned out
  concurrently against one observable, each returning a uniform report.
- Cortex analyzers (TheHive-Project/Cortex-Analyzers): per-observable-type
  applicability and a short taxonomy line (level + namespace + value) per analyzer.
- msticpy TILookup (microsoft/msticpy): provider abstraction keyed by env vars
  and a normalized severity scale aggregated into one verdict.

Every adapter: free-tier API, 6 s timeout, never raises, returns a SourceResult
whose status is one of hit / clean / not_seen / no_key / error / skipped.
A provider with no key is ``no_key`` with ``called=False`` and is never listed
as consulted. ``BLUEDESK_OFFLINE=1`` means no network at all: local IOC set only.

Input syntax accepted by classify_ioc:
  url, domain, IPv4, IPv6, sha256/sha1/md5, email,
  npm ``name@version`` (optionally ``npm:`` prefixed),
  PyPI ``name==version`` or ``pypi:name@version``.
Defanged forms (hxxp, [.], (.), [dot], (dot), [@], [:]) are refanged.
Limitation: the registrable domain used for RDAP is the last two labels
(``a.b.co.uk`` queries ``co.uk``), which is wrong for multi-part public suffixes.
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from bluedesk.logic import _ADVISORIES, _LOCAL_MALICIOUS_URLS, _STAGER_HOSTS

NAME = "Threat Intel Agent"
USER_AGENT = "bluedesk-intel/1.0"
PROVIDER_TIMEOUT_S = 6.0
CACHE_TTL_S = 600.0
NEW_DOMAIN_DAYS = 30

HIT, CLEAN, NOT_SEEN, NO_KEY, ERROR, SKIPPED = "hit", "clean", "not_seen", "no_key", "error", "skipped"
CONTEXT = "context"  # pivot lookups (DNS): shown in Details, never counted as a consulted source
PIVOT_PROVIDER = "DNS pivots"
_CONSULTED = {HIT, CLEAN, NOT_SEEN}


@dataclass
class SourceResult:
    provider: str
    status: str
    detail: str = ""
    severity: int = 0  # 0 info/none, 1 low, 2 suspicious, 3 malicious
    link: str = ""
    called: bool = False
    data: dict = field(default_factory=dict)  # structured extras: first/last seen, ASN, tags, CVSS...


@dataclass
class IntelReport:
    ioc: str
    kind: str
    verdict: str = "unknown"  # malicious | suspicious | clean | unknown
    score: int = 0
    results: list[SourceResult] = field(default_factory=list)
    summary: str = ""
    confidence: str = ""  # low | medium | high (independent source families that agree)
    confidence_note: str = ""
    techniques: list[tuple[str, str, str]] = field(default_factory=list)  # (ATT&CK id, name, why)
    first_seen: str = ""
    last_seen: str = ""
    pivots: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- classify

_PKG = re.compile(r"^(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@([0-9][A-Za-z0-9.+-]*)$")
_PYPI_EQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.+!-]*)$")
_HEX = re.compile(r"^[A-Fa-f0-9]+$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_EMAIL = re.compile(r"^[^@\s]+@((?:[a-z0-9-]+\.)+[a-z]{2,63})$", re.I)
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def _refang(text: str) -> str:
    value = (text or "").strip().strip("<>\"'`")
    value = re.sub(r"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]", ".", value, flags=re.I)
    value = re.sub(r"[\[\(\{]\s*(?:@|at)\s*[\]\)\}]", "@", value, flags=re.I)
    value = re.sub(r"\[:\]", ":", value)
    value = re.sub(r"\[://\]", "://", value)
    value = re.sub(r"^h(?:xx|\*\*|XX)p(s?)://", r"http\1://", value, flags=re.I)
    value = re.sub(r"^fxp://", "ftp://", value, flags=re.I)
    return value.strip()


def classify_ioc(text: str) -> tuple[str, str]:
    """Return (kind, normalized). kind is url|domain|ipv4|ipv6|sha256|sha1|md5|npm|pypi|email|cve|unknown."""
    value = _refang(text)
    if not value:
        return "unknown", ""
    if _CVE.match(value):
        return "cve", value.upper()
    lowered = value.lower()
    if lowered.startswith("pypi:"):
        rest = value[5:].strip()
        match = _PYPI_EQ.match(rest) or _PKG.match(rest)
        if match:
            return "pypi", f"{match.group(1).lower()}=={match.group(2)}"
    match = _PYPI_EQ.match(value)
    if match:
        return "pypi", f"{match.group(1).lower()}=={match.group(2)}"
    if lowered.startswith("npm:"):
        value, lowered = value[4:].strip(), lowered[4:].strip()
    match = _PKG.match(value)
    if match:
        return "npm", f"{match.group(1)}@{match.group(2)}"
    if _SCHEME.match(value):
        parts = urllib.parse.urlsplit(value)
        if parts.netloc:
            rebuilt = urllib.parse.urlunsplit(
                (parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, parts.fragment)
            )
            return "url", rebuilt
        return "unknown", value
    try:
        address = ipaddress.ip_address(value.strip("[]"))
        return ("ipv4" if address.version == 4 else "ipv6"), str(address)
    except ValueError:
        pass
    if _HEX.match(value):
        kind = {64: "sha256", 40: "sha1", 32: "md5"}.get(len(value))
        if kind:
            return kind, lowered
    if _EMAIL.match(value):
        return "email", lowered
    host = lowered.rstrip(".")
    if _DOMAIN.match(host):
        return "domain", host
    head = host.split("/", 1)[0].split(":", 1)[0]
    if "/" in host and (_DOMAIN.match(head) or _is_ip(head)):
        return "url", "http://" + value
    return "unknown", value


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _host_of(kind: str, value: str) -> str:
    if kind == "url":
        return (urllib.parse.urlsplit(value).hostname or "").lower()
    if kind == "domain":
        return value
    if kind == "email":
        return value.rsplit("@", 1)[1]
    return ""


def _registrable(host: str) -> str:
    labels = [label for label in host.split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def defang(text: str) -> str:
    value = re.sub(r"(?i)^http", "hxxp", text)
    value = re.sub(r"(?i)://", "[://]", value) if value.lower().startswith(("ftp", "ws")) else value
    return value.replace(".", "[.]").replace("@", "[@]")


def _shown(kind: str, value: str) -> str:
    if kind in ("url", "domain", "ipv4", "email"):
        return defang(value)
    if kind == "ipv6":
        return value.replace(":", "[:]")
    return value


# ---------------------------------------------------------------- state

class _TokenBucket:
    def __init__(self, capacity: float, per_seconds: float, clock: Callable[[], float] = time.monotonic):
        self.capacity = capacity
        self.rate = capacity / per_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.tokens = float(self.capacity)
        self.stamp = self.clock()

    def take(self) -> bool:
        with self._lock:
            now = self.clock()
            self.tokens = min(self.capacity, self.tokens + (now - self.stamp) * self.rate)
            self.stamp = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True
            return False


_VT_BUCKET = _TokenBucket(4, 60.0)  # VirusTotal public API: 4 requests/minute
_CACHE: dict[tuple[str, str], tuple[float, SourceResult]] = {}
_CACHE_LOCK = threading.Lock()


def _reset_state() -> None:
    """Clear the TTL caches (provider results, CISA KEV catalog) and refill the VirusTotal bucket (tests)."""
    with _CACHE_LOCK:
        _CACHE.clear()
    _VT_BUCKET.reset()
    from bluedesk.skills import intel_cve

    intel_cve.reset_kev()


def _cache_get(provider: str, ioc: str) -> SourceResult | None:
    with _CACHE_LOCK:
        entry = _CACHE.get((provider, ioc))
        if not entry:
            return None
        if entry[0] < time.monotonic():
            _CACHE.pop((provider, ioc), None)
            return None
        return entry[1]


def _cache_put(provider: str, ioc: str, result: SourceResult) -> None:
    if result.status not in _CONSULTED:
        return
    with _CACHE_LOCK:
        _CACHE[(provider, ioc)] = (time.monotonic() + CACHE_TTL_S, result)


def _offline() -> bool:
    return os.environ.get("BLUEDESK_OFFLINE", "") == "1"


def _key(env: str) -> str:
    return os.environ.get(env, "").strip() if env else ""


# ---------------------------------------------------------------- http

class _HttpStatus(Exception):
    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


def _http(url: str, *, timeout: float, headers: dict | None = None, data: bytes | None = None,
          method: str | None = None) -> object:
    """Return parsed JSON. HTTP errors raise _HttpStatus (never echo the URL: GSB keys live in it)."""
    merged = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    merged.update(headers or {})
    request = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise _HttpStatus(exc.code) from None
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    return json.loads(text) if text.strip() else {}


def _form(fields: dict) -> bytes:
    return urllib.parse.urlencode(fields).encode()


def _error_detail(exc: BaseException) -> str:
    if isinstance(exc, _HttpStatus):
        if exc.code == 429:
            return "rate limited (HTTP 429)"
        if exc.code in (401, 403):
            return f"key rejected (HTTP {exc.code})"
        return f"HTTP {exc.code}"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return "timeout"
        return "network error"
    if isinstance(exc, ValueError):
        return "bad response"
    return type(exc).__name__


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


# ---------------------------------------------------------------- adapters
# Each adapter: (kind, value, key, timeout) -> SourceResult. May raise; _run() catches.

_HASHES = ("sha256", "sha1", "md5")


def _vt(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "VirusTotal"
    base = "https://www.virustotal.com/api/v3/"
    gui = "https://www.virustotal.com/gui/"
    if kind == "url":
        path = "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        link = gui + "url/" + hashlib.sha256(value.encode()).hexdigest()
    elif kind in ("domain", "email"):
        host = _host_of(kind, value)
        path, link = "domains/" + host, gui + "domain/" + host
    elif kind in ("ipv4", "ipv6"):
        path, link = "ip_addresses/" + value, gui + "ip-address/" + value
    else:
        path, link = "files/" + value, gui + "file/" + value
    try:
        payload = _http(base + path, timeout=timeout, headers={"x-apikey": key})
    except _HttpStatus as exc:
        if exc.code == 404:
            return SourceResult(name, NOT_SEEN, "not in VirusTotal", 0, link, True)
        raise
    data = _dict(_dict(payload).get("data"))
    if kind == "url" and isinstance(data.get("id"), str) and data["id"]:
        link = gui + "url/" + data["id"]
    attributes = _dict(data.get("attributes"))
    stats = _dict(attributes.get("last_analysis_stats"))
    extra = _vt_extra(attributes)
    if not stats:
        return SourceResult(name, NOT_SEEN, "no analysis yet", 0, link, True, extra)
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    total = sum(int(v) for v in stats.values() if isinstance(v, int))
    detail = f"{malicious}/{total} engines malicious"
    if suspicious:
        detail += f", {suspicious} suspicious"
    if malicious >= 3:
        return SourceResult(name, HIT, detail, 3, link, True, extra)
    if malicious >= 1:
        return SourceResult(name, HIT, detail, 2, link, True, extra)
    return SourceResult(name, CLEAN, detail, 1 if suspicious else 0, link, True, extra)


def _epoch_day(value: object) -> str:
    if isinstance(value, (int, float)) and value > 0:
        return datetime.fromtimestamp(value, timezone.utc).date().isoformat()
    return ""


def _vt_extra(attributes: dict) -> dict:
    extra: dict = {}
    first = attributes.get("first_submission_date") or attributes.get("first_seen_date") or attributes.get("creation_date")
    if _epoch_day(first):
        extra["first_seen"] = _epoch_day(first)
    if _epoch_day(attributes.get("last_submission_date")):
        extra["last_seen"] = _epoch_day(attributes.get("last_submission_date"))
    if isinstance(attributes.get("asn"), int):
        extra["asn"] = f"AS{attributes['asn']}" + (f" {attributes['as_owner']}" if attributes.get("as_owner") else "")
    if isinstance(attributes.get("network"), str):
        extra["network"] = attributes["network"]
    tags = [str(t).lower() for t in _list(attributes.get("tags"))]
    if tags:
        extra["tags"] = tags[:10]
    categories = " ".join(str(v).lower() for v in _dict(attributes.get("categories")).values())
    if "phish" in categories:
        extra["phishing"] = True
    return extra


def _urlscan(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "urlscan.io"
    if kind in ("ipv4", "ipv6"):
        query = f'ip:"{value}"'
    else:
        query = "domain:" + _host_of(kind, value)
    search_link = "https://urlscan.io/search/#" + urllib.parse.quote(query)
    url = "https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode({"q": query, "size": 10})
    payload = _dict(_http(url, timeout=timeout, headers={"API-Key": key} if key else {}))
    results = _list(payload.get("results"))
    total = payload.get("total")
    count = total if isinstance(total, int) else len(results)
    if not results:
        return SourceResult(name, NOT_SEEN, "no public scans", 0, search_link, True)
    flagged = []
    for item in results:
        verdicts = _dict(_dict(item).get("verdicts"))
        if _dict(verdicts.get("overall")).get("malicious") or verdicts.get("malicious") is True:
            flagged.append(item)
    first = _dict(flagged[0] if flagged else results[0])
    uuid = first.get("_id") or _dict(first.get("task")).get("uuid") or ""
    link = f"https://urlscan.io/result/{uuid}/" if uuid else search_link
    if flagged:
        return SourceResult(name, HIT, f"{len(flagged)} of {count} public scans flagged malicious", 2, link, True)
    return SourceResult(name, CLEAN, f"{count} public scans, none flagged", 0, link, True)


def _abuseipdb(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "AbuseIPDB"
    link = "https://www.abuseipdb.com/check/" + value
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90})
    data = _dict(_dict(_http(url, timeout=timeout, headers={"Key": key})).get("data"))
    score = data.get("abuseConfidenceScore")
    if not isinstance(score, int):
        return SourceResult(name, ERROR, "bad response", 0, link, True)
    reports = int(data.get("totalReports") or 0)
    detail = f"abuse confidence {score}%, {reports} reports"
    extra: dict = {}
    if data.get("isTor") is True:
        extra["tor"] = True
        detail += ", Tor exit node"
    if isinstance(data.get("lastReportedAt"), str) and data["lastReportedAt"]:
        extra["last_seen"] = data["lastReportedAt"][:10]
    if data.get("isp"):
        extra["isp"] = str(data["isp"])
    hostnames = [str(h) for h in _list(data.get("hostnames")) if h]
    if hostnames:
        extra["hostnames"] = hostnames[:3]
    if score >= 50:
        return SourceResult(name, HIT, detail, 2, link, True, extra)
    if reports == 0:
        return SourceResult(name, NOT_SEEN, detail, 0, link, True, extra)
    return SourceResult(name, CLEAN, detail, 1 if score >= 25 else 0, link, True, extra)


def _otx(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "AlienVault OTX"
    if kind in ("domain", "email"):
        host = _host_of(kind, value)
        section = "domain" if host == _registrable(host) else "hostname"
        target = host
    else:
        section = {"url": "url", "ipv4": "IPv4", "ipv6": "IPv6"}.get(kind, "file")
        target = value
    quoted = urllib.parse.quote(target, safe="")
    url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{quoted}/general"
    link = f"https://otx.alienvault.com/indicator/{section.lower()}/{quoted}"
    try:
        payload = _dict(_http(url, timeout=timeout, headers={"X-OTX-API-KEY": key}))
    except _HttpStatus as exc:
        if exc.code == 404:
            return SourceResult(name, NOT_SEEN, "not in OTX", 0, link, True)
        raise
    count = _dict(payload.get("pulse_info")).get("count")
    if not isinstance(count, int):
        return SourceResult(name, ERROR, "bad response", 0, link, True)
    extra: dict = {}
    if isinstance(payload.get("asn"), str) and payload["asn"]:
        extra["asn"] = payload["asn"]
    created = sorted(str(_dict(p).get("created") or "")[:10] for p in _list(_dict(payload.get("pulse_info")).get("pulses")))
    created = [c for c in created if c]
    if created:
        extra["first_seen"], extra["last_seen"] = created[0], created[-1]
    if count > 0:
        return SourceResult(name, HIT, f"{count} OTX pulse{'s' if count != 1 else ''}", 2, link, True, extra)
    return SourceResult(name, NOT_SEEN, "0 OTX pulses", 0, link, True, extra)


def _urlhaus(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "URLhaus"
    headers = {"Auth-Key": key}
    if kind == "url":
        payload = _dict(_http("https://urlhaus-api.abuse.ch/v1/url/", timeout=timeout, headers=headers,
                              data=_form({"url": value}), method="POST"))
        status = payload.get("query_status")
        if status == "ok":
            threat = payload.get("threat") or "malware"
            detail = f"listed: {threat}, {payload.get('url_status') or 'status unknown'}"
            extra = {"threat": str(threat)}
            if payload.get("date_added"):
                extra["first_seen"] = str(payload["date_added"])[:10]
            if payload.get("last_online"):
                extra["last_seen"] = str(payload["last_online"])[:10]
            return SourceResult(name, HIT, detail, 3, payload.get("urlhaus_reference") or "", True, extra)
    else:
        host = _host_of(kind, value) or value
        payload = _dict(_http("https://urlhaus-api.abuse.ch/v1/host/", timeout=timeout, headers=headers,
                              data=_form({"host": host}), method="POST"))
        status = payload.get("query_status")
        if status == "ok":
            urls = _list(payload.get("urls"))
            online = sum(1 for item in urls if _dict(item).get("url_status") == "online")
            count = payload.get("url_count") or len(urls)
            detail = f"{count} malware URLs on this host, {online} online"
            extra = {"threat": "malware_download"}
            if payload.get("firstseen"):
                extra["first_seen"] = str(payload["firstseen"])[:10]
            return SourceResult(name, HIT, detail, 3 if online else 2, payload.get("urlhaus_reference") or "", True, extra)
    if status in ("no_results", "invalid_url", "invalid_host"):
        search = "https://urlhaus.abuse.ch/browse.php?search=" + urllib.parse.quote(_host_of(kind, value) or value, safe="")
        return SourceResult(name, NOT_SEEN, "not listed", 0, search, True)
    return SourceResult(name, ERROR, f"query_status {status}", 0, "", True)


def _threatfox(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "ThreatFox"
    term = _host_of(kind, value) if kind == "email" else value
    # ThreatFox stores IPs as ip:port, so an IP needs the default wildcard search.
    exact = kind not in ("ipv4", "ipv6")
    body = json.dumps({"query": "search_ioc", "search_term": term, "exact_match": exact}).encode()
    payload = _dict(_http("https://threatfox-api.abuse.ch/api/v1/", timeout=timeout, data=body, method="POST",
                          headers={"Auth-Key": key, "Content-Type": "application/json"}))
    status = payload.get("query_status")
    if status == "ok":
        rows = [_dict(row) for row in _list(payload.get("data"))]
        if not rows:
            return SourceResult(name, NOT_SEEN, "not listed", 0, "", True)
        top = rows[0]
        malware = top.get("malware_printable") or top.get("malware") or "malware"
        threat = top.get("threat_type") or "ioc"
        link = f"https://threatfox.abuse.ch/ioc/{top.get('id')}/" if top.get("id") else ""
        extra = {"threat_type": str(threat)}
        firsts = sorted(str(r.get("first_seen") or "")[:10] for r in rows if r.get("first_seen"))
        lasts = sorted(str(r.get("last_seen") or "")[:10] for r in rows if r.get("last_seen"))
        if firsts:
            extra["first_seen"] = firsts[0]
        if lasts:
            extra["last_seen"] = lasts[-1]
        return SourceResult(name, HIT, f"{malware} ({threat}), {len(rows)} record(s)", 3, link, True, extra)
    if status in ("no_result", "no_results"):
        search = "https://threatfox.abuse.ch/browse.php?search=ioc%3A" + urllib.parse.quote(term, safe="")
        return SourceResult(name, NOT_SEEN, "not listed", 0, search, True)
    return SourceResult(name, ERROR, f"query_status {status}", 0, "", True)


def _malwarebazaar(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "MalwareBazaar"
    payload = _dict(_http("https://mb-api.abuse.ch/api/v1/", timeout=timeout, headers={"Auth-Key": key},
                          data=_form({"query": "get_info", "hash": value}), method="POST"))
    status = payload.get("query_status")
    if status == "ok":
        row = _dict((_list(payload.get("data")) or [{}])[0])
        sha = row.get("sha256_hash") or (value if kind == "sha256" else "")
        signature = row.get("signature") or "unknown family"
        file_type = row.get("file_type") or "file"
        link = f"https://bazaar.abuse.ch/sample/{sha}/" if sha else ""
        extra = {"malware_file": True}
        if row.get("first_seen"):
            extra["first_seen"] = str(row["first_seen"])[:10]
        if row.get("last_seen"):
            extra["last_seen"] = str(row["last_seen"])[:10]
        return SourceResult(name, HIT, f"sample: {signature} ({file_type})", 3, link, True, extra)
    if status in ("hash_not_found", "no_results"):
        search = f"https://bazaar.abuse.ch/browse.php?search={kind}%3A{value}"
        return SourceResult(name, NOT_SEEN, "hash not found", 0, search, True)
    return SourceResult(name, ERROR, f"query_status {status}", 0, "", True)


def _gsb(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "Google Safe Browsing"
    link = "https://transparencyreport.google.com/safe-browsing/search?url=" + urllib.parse.quote(value, safe="")
    body = json.dumps({
        "client": {"clientId": "bluedesk", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": value}],
        },
    }).encode()
    url = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + urllib.parse.quote(key)
    payload = _dict(_http(url, timeout=timeout, data=body, method="POST", headers={"Content-Type": "application/json"}))
    matches = [_dict(m) for m in _list(payload.get("matches"))]
    if matches:
        kinds = sorted({str(m.get("threatType") or "THREAT") for m in matches})
        extra = {"phishing": True} if "SOCIAL_ENGINEERING" in kinds else {}
        return SourceResult(name, HIT, "flagged " + ", ".join(kinds), 3, link, True, extra)
    return SourceResult(name, CLEAN, "no Safe Browsing match", 0, link, True)


def _osv(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "OSV.dev"
    if kind == "npm":
        package, version = value.rsplit("@", 1)
        ecosystem = "npm"
    else:
        package, version = value.split("==", 1)
        ecosystem = "PyPI"
    link = f"https://osv.dev/list?ecosystem={ecosystem}&q={urllib.parse.quote(package)}"
    body = json.dumps({"package": {"name": package, "ecosystem": ecosystem}, "version": version}).encode()
    payload = _dict(_http("https://api.osv.dev/v1/query", timeout=timeout, data=body, method="POST",
                          headers={"Content-Type": "application/json"}))
    ids: list[str] = []
    summaries: list[str] = []
    for vuln in _list(payload.get("vulns")):
        vuln = _dict(vuln)
        candidates = [vuln.get("id")] + _list(vuln.get("aliases"))
        for item in candidates:
            if isinstance(item, str) and item and item not in ids:
                ids.append(item)
        summary = vuln.get("summary")
        if isinstance(summary, str) and summary.strip() and summary.strip().rstrip(".") not in summaries:
            summaries.append(summary.strip().rstrip("."))
    if not ids:
        return SourceResult(name, CLEAN, "no known advisories for this version", 0, link, True)
    ids.sort(key=lambda item: (not item.startswith("MAL-"), not item.startswith("GHSA-"), item))
    shown = ", ".join(ids[:6]) + (f" (+{len(ids) - 6} more)" if len(ids) > 6 else "")
    detail = shown + (f" ({'; '.join(summaries[:2])})" if summaries else "")
    first = ids[0]
    link = f"https://osv.dev/vulnerability/{first}"
    malicious = any(item.startswith("MAL-") for item in ids)
    return SourceResult(name, HIT, detail, 3 if malicious else 2, link, True, {"malicious_package": malicious})


def _rdap(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "RDAP"
    domain = _registrable(_host_of(kind, value))
    link = "https://rdap.org/domain/" + domain
    try:
        payload = _dict(_http(link, timeout=timeout, headers={"Accept": "application/rdap+json, application/json"}))
    except _HttpStatus as exc:
        if exc.code == 404:
            return SourceResult(name, NOT_SEEN, "no RDAP record", 0, link, True)
        raise
    registered = None
    for event in _list(payload.get("events")):
        event = _dict(event)
        if event.get("eventAction") == "registration" and isinstance(event.get("eventDate"), str):
            registered = _parse_date(event["eventDate"])
            break
    if registered is None:
        return SourceResult(name, NOT_SEEN, "no registration date published", 0, link, True)
    age = (datetime.now(timezone.utc) - registered).days
    when = registered.date().isoformat()
    extra = {"registered": when}
    if age < NEW_DOMAIN_DAYS:
        extra["new_domain"] = True
        return SourceResult(name, HIT, f"newly registered (<{NEW_DOMAIN_DAYS} days): {when}, {age} days old", 2, link,
                            True, extra)
    return SourceResult(name, CLEAN, f"registered {when} ({age} days old)", 0, link, True, extra)


def _parse_date(text: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _local(kind: str, value: str) -> SourceResult:
    name = "Local IOC set"
    if kind in ("npm", "pypi"):
        package, version = value.rsplit("@", 1) if kind == "npm" else value.split("==", 1)
        row = _ADVISORIES.get((package, version)) if kind == "npm" else None
        if row:
            ids = sorted(row[0], key=lambda item: (not item.startswith("MAL-"), item))
            severity = 3 if any(item.startswith("MAL-") for item in ids) else 2
            return SourceResult(name, HIT, f"known-bad pin: {', '.join(ids)}; last clean {row[1]}", severity, "", True,
                                {"malicious_package": severity == 3})
        return SourceResult(name, NOT_SEEN, "not in local advisory table", 0, "", True)
    lowered = value.lower().rstrip("/")
    urls = {item.lower().rstrip("/") for item in _LOCAL_MALICIOUS_URLS}
    if kind == "url" and lowered in urls:
        return SourceResult(name, HIT, "listed in BlueDesk local IOC set", 3, "", True)
    host = _host_of(kind, value)
    if host:
        for stager in _STAGER_HOSTS:
            if host == stager or host.endswith("." + stager):
                return SourceResult(name, HIT, "known payload-stager host (paste/gist service)", 2, "", True,
                                    {"stager": True})
        for url in urls:
            if (urllib.parse.urlsplit(url).hostname or "") == host:
                return SourceResult(name, HIT, "host of a listed IOC URL", 3 if kind == "domain" else 2, "", True)
    return SourceResult(name, NOT_SEEN, "not in local IOC set", 0, "", True)


# ---------------------------------------------------------------- registry

_NET_KINDS = ("url", "domain", "ipv4", "ipv6", "email") + _HASHES


def _lazy(module: str, attr: str) -> Callable[[str, str, str, float], SourceResult]:
    """Adapter living in a sibling module that imports this one (avoids a circular import)."""
    def call(kind: str, value: str, key: str, timeout: float) -> SourceResult:
        import importlib

        return getattr(importlib.import_module(f"bluedesk.skills.{module}"), attr)(kind, value, key, timeout)
    call.__name__ = attr
    return call


@dataclass(frozen=True)
class _Provider:
    name: str
    kinds: tuple[str, ...]
    env: str
    fn: Callable[[str, str, str, float], SourceResult]
    key_required: bool = True
    signup: str = ""


PROVIDERS: tuple[_Provider, ...] = (
    _Provider("OSV.dev", ("npm", "pypi"), "", _osv, False, "no key"),
    _Provider("VirusTotal", ("url", "domain", "ipv4", "ipv6", "email") + _HASHES, "VIRUSTOTAL_API_KEY", _vt, True,
              "https://www.virustotal.com/gui/join-us"),
    _Provider("Google Safe Browsing", ("url",), "GOOGLE_SAFE_BROWSING_KEY", _gsb, True,
              "https://developers.google.com/safe-browsing/v4/get-started"),
    _Provider("URLhaus", ("url", "domain", "ipv4", "email"), "ABUSECH_AUTH_KEY", _urlhaus, True, "https://auth.abuse.ch/"),
    _Provider("ThreatFox", _NET_KINDS, "ABUSECH_AUTH_KEY", _threatfox, True, "https://auth.abuse.ch/"),
    _Provider("MalwareBazaar", _HASHES, "ABUSECH_AUTH_KEY", _malwarebazaar, True, "https://auth.abuse.ch/"),
    _Provider("AlienVault OTX", ("url", "domain", "ipv4", "ipv6", "email") + _HASHES, "OTX_API_KEY", _otx, True,
              "https://otx.alienvault.com/"),
    _Provider("AbuseIPDB", ("ipv4", "ipv6"), "ABUSEIPDB_API_KEY", _abuseipdb, True, "https://www.abuseipdb.com/register"),
    _Provider("urlscan.io", ("url", "domain", "ipv4", "ipv6"), "URLSCAN_API_KEY", _urlscan, False,
              "https://urlscan.io/user/signup"),
    _Provider("RDAP", ("url", "domain", "email"), "", _rdap, False, "no key"),
    # CVE intelligence (bluedesk.skills.intel_cve): all keyless; NVD_API_KEY only raises NVD's rate limit.
    _Provider("NVD", ("cve",), "NVD_API_KEY", _lazy("intel_cve", "nvd"), False, "optional key"),
    _Provider("FIRST EPSS", ("cve",), "", _lazy("intel_cve", "epss"), False, "no key"),
    _Provider("CISA KEV", ("cve",), "", _lazy("intel_cve", "kev"), False, "no key"),
)

# DNS-over-HTTPS pivots (bluedesk.skills.intel_context). Context only: never a consulted source.
_PIVOT = _Provider(PIVOT_PROVIDER, ("url", "domain", "ipv4", "ipv6", "email"), "", _lazy("intel_context", "dns_pivots"),
                   False, "no key")

# A clean answer from these counts toward a "clean" verdict; others are context only.
_AUTHORITATIVE_CLEAN = {"VirusTotal", "Google Safe Browsing", "OSV.dev", "AbuseIPDB"}


def configured_providers() -> list[str]:
    """Providers usable right now: keyless ones plus keyed ones whose env var is set. Empty when offline."""
    names = ["Local IOC set"]
    if _offline():
        return names
    for provider in PROVIDERS:
        if not provider.key_required or _key(provider.env):
            names.append(provider.name)
    return names


# ---------------------------------------------------------------- engine

def _run(provider: _Provider, kind: str, value: str, key: str, timeout: float) -> SourceResult:
    try:
        result = provider.fn(kind, value, key, timeout)
    except Exception as exc:  # never raise out of an adapter
        result = SourceResult(provider.name, ERROR, _error_detail(exc), 0, "", True)
    if not isinstance(result, SourceResult):
        result = SourceResult(provider.name, ERROR, "bad adapter result", 0, "", True)
    _cache_put(provider.name, f"{kind}:{value}", result)
    return result


def _plan(kind: str, value: str) -> tuple[list[SourceResult | None], list[tuple[int, _Provider, str]]]:
    """Return ordered result slots (None = pending network call) and the jobs to run."""
    slots: list[SourceResult | None] = []
    jobs: list[tuple[int, _Provider, str]] = []
    if kind == "unknown":
        return slots, jobs
    offline = _offline()
    for provider in PROVIDERS:
        if kind not in provider.kinds:
            continue
        if kind == "url" and provider.name == "RDAP" and _is_ip(_host_of(kind, value)):
            continue
        key = _key(provider.env)
        if offline:
            slots.append(SourceResult(provider.name, SKIPPED, "offline", 0, "", False))
            continue
        if provider.key_required and not key:
            slots.append(SourceResult(provider.name, NO_KEY, "not configured", 0, "", False))
            continue
        cached = _cache_get(provider.name, f"{kind}:{value}")
        if cached is not None:
            slots.append(cached)
            continue
        if provider.name == "VirusTotal" and not _VT_BUCKET.take():
            slots.append(SourceResult(provider.name, SKIPPED, "rate limit (4/min free tier)", 0, "", False))
            continue
        slots.append(None)
        jobs.append((len(slots) - 1, provider, key))
    if kind != "cve":
        slots.append(_local(kind, value))
    return slots, jobs


def _plan_pivots(kind: str, value: str, slots: list, jobs: list) -> None:
    if _offline() or kind not in _PIVOT.kinds:
        return
    slots.append(None)
    jobs.append((len(slots) - 1, _PIVOT, ""))


def _execute(plans: list[tuple[str, str, list, list]], budget_s: float) -> None:
    """Run every planned job on one pool under one wall-clock deadline. Late jobs become error: timeout."""
    total = sum(len(plan[3]) for plan in plans)
    if not total:
        return
    deadline = time.monotonic() + max(0.1, budget_s)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(16, total), thread_name_prefix="intel")
    submitted: list[tuple[concurrent.futures.Future, list, int, _Provider]] = []
    try:
        for kind, value, slots, jobs in plans:
            for index, provider, key in jobs:
                timeout = min(PROVIDER_TIMEOUT_S, max(0.5, deadline - time.monotonic()))
                future = pool.submit(_run, provider, kind, value, key, timeout)
                submitted.append((future, slots, index, provider))
        concurrent.futures.wait([item[0] for item in submitted], timeout=max(0.0, deadline - time.monotonic()))
    finally:
        # Never block on stragglers: `with ThreadPoolExecutor()` would wait for them.
        pool.shutdown(wait=False, cancel_futures=True)
    for future, slots, index, provider in submitted:
        if future.done() and not future.cancelled() and future.exception() is None:
            slots[index] = future.result()
        else:
            slots[index] = SourceResult(provider.name, ERROR, "timeout", 0, "", True)


def _aggregate(report: IntelReport) -> None:
    if report.kind == "cve":
        from bluedesk.skills import intel_cve

        intel_cve.aggregate(report)
        return
    consulted = [r for r in report.results if r.status in _CONSULTED]
    high = [r for r in consulted if r.severity >= 3]
    mid = [r for r in consulted if r.severity == 2]
    low = [r for r in consulted if r.severity == 1]
    if high:
        report.verdict = "malicious"
        report.score = min(100, 75 + 10 * (len(high) - 1) + 5 * len(mid))
    elif mid:
        report.verdict = "suspicious"
        report.score = min(69, 40 + 10 * (len(mid) - 1) + 5 * len(low))
    elif any(r.status == CLEAN and r.provider in _AUTHORITATIVE_CLEAN for r in consulted):
        report.verdict = "clean"
        report.score = min(20, 5 * len(low))
    else:
        report.verdict = "unknown"
        report.score = min(20, 5 * len(low))
    flagged = high + mid
    if report.kind == "unknown":
        report.summary = "Not a recognised indicator."
    elif flagged:
        names = ", ".join(r.provider for r in flagged)
        report.summary = f"{len(flagged)} of {len(consulted)} consulted sources flag it ({names})."
    elif report.verdict == "clean":
        report.summary = f"No flag from {len(consulted)} consulted sources."
    else:
        report.summary = "No source has seen it; that is not a clean verdict."


def _report(ioc: str, kind: str, value: str, slots: list) -> IntelReport:
    filled = [s for s in slots if s is not None]
    pivots = [s for s in filled if s.provider == PIVOT_PROVIDER]
    report = IntelReport(ioc=value or (ioc or "").strip(), kind=kind,
                         results=[s for s in filled if s.provider != PIVOT_PROVIDER])
    _aggregate(report)
    try:
        from bluedesk.skills import intel_context

        intel_context.annotate(report, pivots)
    except Exception:  # analyst context is a bonus; never lose the verdict over it
        pass
    return report


def enrich_one(ioc: str, budget_s: float = 12.0) -> IntelReport:
    """Classify one IOC and fan out to every applicable provider concurrently (plus DNS pivots)."""
    kind, value = classify_ioc(ioc)
    slots, jobs = _plan(kind, value)
    _plan_pivots(kind, value, slots, jobs)
    _execute([(kind, value, slots, jobs)], budget_s)
    return _report(ioc, kind, value, slots)


def enrich_many(iocs: list[str], budget_s: float = 15.0, max_iocs: int = 10) -> list[IntelReport]:
    """Enrich up to max_iocs distinct IOCs under one shared wall-clock budget."""
    seen: set[tuple[str, str]] = set()
    plans: list[tuple[str, str, list, list]] = []
    originals: list[str] = []
    for raw in iocs or []:
        kind, value = classify_ioc(raw)
        if kind == "unknown" or (kind, value) in seen:
            continue
        seen.add((kind, value))
        slots, jobs = _plan(kind, value)
        plans.append((kind, value, slots, jobs))
        originals.append(raw)
        if len(plans) >= max_iocs:
            break
    _execute(plans, budget_s)
    return [_report(raw, kind, value, slots) for raw, (kind, value, slots, _jobs) in zip(originals, plans)]


_ORDER = {HIT: 0, CLEAN: 1, NOT_SEEN: 2, ERROR: 3, SKIPPED: 4, NO_KEY: 5}


# What each source actually checked, shown on its evidence line.
_CHECKS = {
    "VirusTotal": "AV engine verdicts",
    "Google Safe Browsing": "Safe Browsing threat lists",
    "URLhaus": "abuse.ch malware URL feed",
    "ThreatFox": "abuse.ch IOC feed",
    "MalwareBazaar": "abuse.ch malware samples",
    "AlienVault OTX": "community threat pulses",
    "AbuseIPDB": "abuse reports, last 90 days",
    "urlscan.io": "public sandbox scans",
    "RDAP": "domain registration record",
    "OSV.dev": "advisories for this exact version",
    "Local IOC set": "BlueDesk curated IOCs",
    "NVD": "CVE record and CVSS",
    "FIRST EPSS": "30-day exploitation probability",
    "CISA KEV": "known exploited catalog",
}


def _detail_line(result: SourceResult) -> str:
    label = {NOT_SEEN: "not seen"}.get(result.status, result.status)
    line = f"- {result.provider}: {label}"
    if result.detail and result.detail != label:
        line += f" ({result.detail})"
    if result.status in _CONSULTED and result.provider in _CHECKS:
        line += f" [checked {_CHECKS[result.provider]}]"
    if result.link and result.status in _CONSULTED:
        line += f" <{result.link}>"
    return line


def _bottom_line(report: IntelReport, shown: str) -> str:
    if report.kind == "cve":
        from bluedesk.skills import intel_cve

        return intel_cve.bottom_line(report)
    package = report.kind in ("npm", "pypi")
    if report.verdict == "malicious":
        return (f"`{shown}` is a known-malicious package release. Do not install it." if package
                else f"`{shown}` is known-malicious infrastructure. Do not visit it or send data to it.")
    if report.verdict == "suspicious":
        return f"At least one source flags `{shown}`. Treat it as unsafe until someone reviews the context."
    if report.verdict == "clean":
        return f"No consulted source flags `{shown}`. That lowers the risk, but it does not prove it is safe."
    if report.kind == "unknown":
        return "We could not read this as an indicator."
    return f"No source has seen `{shown}`. New infrastructure often looks like this, so check where it came from."


def _recommendation(report: IntelReport) -> list[str]:
    if report.kind == "cve":
        from bluedesk.skills import intel_cve

        return intel_cve.patch_guidance(report)
    package = report.kind in ("npm", "pypi")
    if report.verdict == "malicious":
        if package:
            return ["Do not install this version. Pin the last clean release.",
                    "Purge it from lockfiles and package caches.",
                    "Rotate secrets on any machine that installed it."]
        return ["Block it at DNS, the web proxy and the mail gateway.",
                "Search logs and mailboxes for it.",
                "Reset credentials for anyone who visited it or submitted data."]
    if report.verdict == "suspicious":
        return ["Do not open or install it yet.", "Ask someone to review where it came from."]
    if report.verdict == "clean":
        return ["No action needed. Keep normal caution."]
    if report.kind == "unknown":
        return ["Send an npm package@version, PyPI name==version, URL, domain, IP, email, file hash or CVE id."]
    return ["Check the context before you trust it. Absence of evidence is not a clean verdict."]


def format_intel(report: IntelReport) -> str:
    """Render a report as chat Markdown. The IOC is defanged; provider report links stay clickable."""
    shown = _shown(report.kind, report.ioc)
    lines = [f"**{NAME}: {report.verdict.upper()} ({report.score}/100)** for `{shown}` ({report.kind})", "",
             _bottom_line(report, shown)]
    offline = [r for r in report.results if r.status == SKIPPED and r.detail == "offline"]
    ordered = sorted(
        (r for r in report.results if r not in offline and r.status != NO_KEY),
        key=lambda r: (_ORDER.get(r.status, 6), -r.severity),
    )
    if ordered:
        lines += ["", "**What we found**"]
        lines.extend(_detail_line(r) for r in ordered[:5])
    context = _context_lines(report)
    if context:
        lines += ["", "**Analyst context**"] + context
    lines += ["", "**What to do now**"]
    lines += [f"{i}. {step}" for i, step in enumerate(_recommendation(report), 1)]
    details = [_detail_line(r) for r in ordered[5:]]
    if report.summary:
        details.append("- Summary: " + report.summary)
    if report.pivots:
        details.append("- Pivots: " + "; ".join(report.pivots))
    no_key = [r.provider for r in report.results if r.status == NO_KEY]
    if no_key:
        details.append("- Not configured, so not called: " + ", ".join(no_key))
    if offline:
        details.append(f"- Network providers: offline (BLUEDESK_OFFLINE=1), {len(offline)} not called")
    if details:
        lines += ["", "**Details**"] + details
    consulted = [r.provider for r in ordered if r.status in _CONSULTED and r.called]
    lines += ["", "Checked by: " + (", ".join(consulted) if consulted else "none") + "."]
    return "\n".join(lines)


def _context_lines(report: IntelReport) -> list[str]:
    if report.kind == "unknown":
        return []
    lines = []
    if report.confidence:
        lines.append(f"- Confidence: {report.confidence}" + (f" ({report.confidence_note})" if report.confidence_note else ""))
    if report.techniques:
        lines.append("- MITRE ATT&CK hints: " + "; ".join(f"{tid} {name} ({why})" for tid, name, why in report.techniques[:3]))
    if report.kind == "cve":
        seen = [item for item in (report.first_seen, report.last_seen) if item]
    else:
        seen = ([f"first seen {report.first_seen}"] if report.first_seen else []) + \
               ([f"last seen {report.last_seen}"] if report.last_seen else [])
    if seen:
        lines.append(("- Timeline: " if report.kind == "cve" else "- Activity: ") + ", ".join(seen))
    return lines


def enrich_lines(iocs: list[str]) -> list[str]:
    """Lines for the Phish agent's enrich callback: which sources were consulted, then one line per IOC.

    Flagged IOCs carry their evidence. An IOC no source has seen says so: fresh, unlisted infrastructure
    is itself worth knowing, and the customer should see that the paid lookups actually ran.
    """
    reports = enrich_many(iocs)
    if not reports:
        return []
    consulted = sorted({r.provider for rep in reports for r in rep.results if r.called})
    lines = [f"{NAME}: checked {len(reports)} indicator(s) against {', '.join(consulted) or 'the local IOC set only'}"]
    for report in reports:
        shown = _shown(report.kind, report.ioc)
        if report.kind == "cve":
            lines.append(f"{NAME}: {shown} {report.verdict.upper()} ({report.score}/100): {report.summary}")
            continue
        if report.verdict in ("malicious", "suspicious"):
            hits = [r for r in report.results if r.status == HIT and r.severity >= 2]
            evidence = "; ".join(f"{r.provider}: {r.detail}" for r in hits[:3])
            line = f"{NAME}: {shown} {report.verdict.upper()} ({report.score}/100)"
            lines.append(line + (f": {evidence}" if evidence else ""))
            continue
        notes = [f"{r.provider}: {r.detail}" for r in report.results if r.called and r.status != HIT and r.detail][:2]
        lines.append(f"{shown}: no threat-intel hits yet, likely fresh or unlisted infrastructure" + (f" ({'; '.join(notes)})" if notes else ""))
    return lines


