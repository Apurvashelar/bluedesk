"""Analyst context for Threat Intel verdicts: confidence, MITRE ATT&CK hints, activity window, pivots.

Pattern credits (no code copied): OpenCTI/MISP confidence from independent corroboration, and
IntelOwl/Cortex "pivot" analyzers (DNS resolution from a domain, reverse DNS from an IP).

Everything here is derived from fields the providers actually returned; nothing is guessed.
DNS pivots use Google's public DNS-over-HTTPS JSON API (https://dns.google/resolve, keyless).
"""

from __future__ import annotations

import ipaddress
import urllib.parse

from bluedesk.skills.intel_sources import (
    CLEAN,
    CONTEXT,
    HIT,
    PIVOT_PROVIDER,
    IntelReport,
    SourceResult,
    _dict,
    _host_of,
    _http,
    _list,
)

DOH_URL = "https://dns.google/resolve?"

# Sources run by one operator count once toward agreement.
_FAMILY = {"URLhaus": "abuse.ch", "ThreatFox": "abuse.ch", "MalwareBazaar": "abuse.ch"}
_NOT_INDEPENDENT = {"Local IOC set"}

ATTACK = {
    "T1090.003": "Proxy: Multi-hop Proxy",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1204.002": "User Execution: Malicious File",
    "T1105": "Ingress Tool Transfer",
    "T1071": "Application Layer Protocol",
    "T1195.001": "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
    "T1583.001": "Acquire Infrastructure: Domains",
    "T1190": "Exploit Public-Facing Application",
    "T1203": "Exploitation for Client Execution",
    "T1068": "Exploitation for Privilege Escalation",
}


def _families(results: list[SourceResult]) -> set[str]:
    return {_FAMILY.get(r.provider, r.provider) for r in results if r.provider not in _NOT_INDEPENDENT}


def confidence(report: IntelReport) -> tuple[str, str]:
    results = [r for r in report.results if r.called]
    if report.kind == "cve":
        answered = _families([r for r in results if r.status in (HIT, CLEAN)])
        level = "high" if len(answered) >= 3 else "medium" if len(answered) == 2 else "low"
        return level, f"{len(answered)} of 3 CVE sources answered"
    if report.verdict in ("malicious", "suspicious"):
        agree = _families([r for r in results if r.status == HIT and r.severity >= 2])
        disagree = _families([r for r in results if r.status == CLEAN and r.severity == 0])
        level = "high" if len(agree) >= 3 else "medium" if len(agree) == 2 else "low"
        if level == "high" and len(disagree) > len(agree):
            level = "medium"
        note = f"{len(agree)} independent source{'s' if len(agree) != 1 else ''} agree"
        if not agree and any(r.status == HIT for r in results):
            note = "only the BlueDesk local IOC set flags it"
        if disagree:
            note += f", {len(disagree)} see{'s' if len(disagree) == 1 else ''} nothing bad"
        return level, note
    if report.verdict == "clean":
        clean = _families([r for r in results if r.status == CLEAN])
        level = "high" if len(clean) >= 3 else "medium" if len(clean) == 2 else "low"
        return level, f"{len(clean)} independent source{'s' if len(clean) != 1 else ''} report it clean"
    return "low", "no source has data on it"


def techniques(report: IntelReport) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []

    def add(tid: str, why: str) -> None:
        if all(item[0] != tid for item in found):
            found.append((tid, ATTACK[tid], why))

    hits = [r for r in report.results if r.status == HIT]
    flagged = report.verdict in ("malicious", "suspicious")
    for r in report.results:
        data = r.data or {}
        tags = data.get("tags") or []
        hostnames = " ".join(data.get("hostnames") or [])
        if data.get("tor") or "tor" in tags or "tor-exit" in hostnames:
            add("T1090.003", f"Tor exit node per {r.provider}")
    if report.kind == "cve":
        nvd = next((r.data for r in report.results if r.provider == "NVD"), {}) or {}
        vector, av = nvd.get("vector", ""), nvd.get("attack_vector", "").upper()
        if report.verdict in ("critical-priority", "high-priority"):
            if av in ("NETWORK", "ADJACENT_NETWORK") and "UI:R" not in vector:
                add("T1190", "remotely exploitable without user interaction")
            elif av in ("NETWORK", "ADJACENT_NETWORK"):
                add("T1203", "exploited by getting a user to open content")
            elif av in ("LOCAL", "PHYSICAL"):
                add("T1068", "local attack vector")
        return found
    if not flagged:
        return found
    for r in hits:
        data = r.data or {}
        if data.get("phishing") and report.kind in ("url", "domain", "email"):
            add("T1566.002", f"{r.provider} lists it as phishing")
        if data.get("malicious_package"):
            add("T1195.001", f"{r.provider} marks this release malicious")
        if data.get("malware_file") or (report.kind in ("sha256", "sha1", "md5") and r.severity >= 3):
            add("T1204.002", f"{r.provider} knows it as a malware sample")
        threat = str(data.get("threat_type") or data.get("threat") or "").lower()
        if "botnet_cc" in threat or threat == "c2":
            add("T1071", f"{r.provider} lists it as command and control")
        if "payload" in threat or "malware_download" in threat or data.get("stager"):
            add("T1105", f"{r.provider} shows it serving payloads")
        if data.get("new_domain"):
            add("T1583.001", "domain registered in the last 30 days")
    return found


def _earliest(values: list[tuple[str, str]]) -> str:
    values = sorted(v for v in values if v[0])
    return f"{values[0][0]} ({values[0][1]})" if values else ""


def _latest(values: list[tuple[str, str]]) -> str:
    values = sorted(v for v in values if v[0])
    return f"{values[-1][0]} ({values[-1][1]})" if values else ""


def annotate(report: IntelReport, pivot_results: list[SourceResult] | None = None) -> None:
    """Fill confidence, ATT&CK hints, first/last seen and pivots on a finished report. Never raises."""
    if report.kind == "unknown":
        return
    try:
        report.confidence, report.confidence_note = confidence(report)
        report.techniques = techniques(report)
        firsts = [(str(r.data.get("first_seen") or ""), r.provider) for r in report.results if r.data]
        lasts = [(str(r.data.get("last_seen") or ""), r.provider) for r in report.results if r.data]
        if report.kind == "cve":
            published = next((r.data.get("first_seen") for r in report.results if r.provider == "NVD" and r.data), "")
            added = next((r.data.get("date_added") for r in report.results if r.provider == "CISA KEV" and r.data), "")
            report.first_seen = f"published {published} (NVD)" if published else ""
            report.last_seen = f"added to CISA KEV {added}" if added else ""
        else:
            report.first_seen, report.last_seen = _earliest(firsts), _latest(lasts)
        report.pivots = pivots(report, pivot_results or [])
    except Exception:
        pass


def pivots(report: IntelReport, pivot_results: list[SourceResult]) -> list[str]:
    items: list[str] = []
    if report.kind in ("url", "email"):
        host = _host_of(report.kind, report.ioc)
        if host:
            items.append(f"host {host.replace('.', '[.]')}")
    for r in report.results:
        data = r.data or {}
        if data.get("asn"):
            items.append(f"{data['asn']} ({r.provider})")
        if data.get("network"):
            items.append(f"network {data['network']}")
        if data.get("isp"):
            items.append(f"ISP {data['isp']}")
        if data.get("hostnames"):
            items.append("hostnames " + ", ".join(h.replace(".", "[.]") for h in data["hostnames"]))
        if data.get("registered"):
            items.append(f"registered {data['registered']}")
    for r in pivot_results:
        if r.status == CONTEXT:
            items.extend(r.data.get("pivots") or [])
    seen: list[str] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return seen[:8]


# ---------------------------------------------------------------- DNS pivots (DoH)


def _doh(name: str, rtype: str, timeout: float) -> list[str]:
    url = DOH_URL + urllib.parse.urlencode({"name": name, "type": rtype})
    payload = _dict(_http(url, timeout=timeout, headers={"Accept": "application/dns-json"}))
    wanted = {"A": 1, "AAAA": 28, "PTR": 12}[rtype]
    return [str(_dict(a).get("data") or "").rstrip(".") for a in _list(payload.get("Answer"))
            if _dict(a).get("type") == wanted and _dict(a).get("data")]


def dns_pivots(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    """Domain/URL/email -> resolved IPs; IP -> reverse DNS. Context only, never a verdict source."""
    found: list[str] = []
    host = _host_of(kind, value) if kind in ("url", "domain", "email") else value
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        ptr = _doh(address.reverse_pointer, "PTR", timeout)
        if ptr:
            found.append("reverse DNS " + ", ".join(p.replace(".", "[.]") for p in ptr[:3]))
    elif host:
        ips = _doh(host, "A", timeout)
        if ips:
            found.append(f"resolves to {', '.join(ip.replace('.', '[.]') for ip in ips[:4])}"
                         + (f" (+{len(ips) - 4})" if len(ips) > 4 else "") + " via dns.google")
        else:
            found.append("no A record (dns.google)")
    return SourceResult(PIVOT_PROVIDER, CONTEXT, "", 0, "", False, {"pivots": found})
