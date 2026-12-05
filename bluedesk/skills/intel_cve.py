"""CVE intelligence for the Threat Intel Agent: NVD, FIRST EPSS and CISA KEV (all free and keyless).

Prioritisation follows the common CTI practice (CISA KEV first, then EPSS, then CVSS):
- critical-priority: in CISA KEV (exploited in the wild) or EPSS >= 0.5
- high-priority:     CVSS >= 9.0 or EPSS >= 0.1
- medium-priority:   CVSS >= 7.0
- low-priority:      anything else with a record
- unknown:           no source knows the id

Adapters follow the intel_sources contract: (kind, value, key, timeout) -> SourceResult, may raise
(the engine catches). The KEV catalog (~2 MB) is downloaded once and kept in memory with a TTL.
"""

from __future__ import annotations

import threading
import time
import urllib.parse

from bluedesk.skills.intel_sources import (
    _CONSULTED,
    CLEAN,
    ERROR,
    HIT,
    NOT_SEEN,
    IntelReport,
    SourceResult,
    _dict,
    _http,
    _HttpStatus,
    _list,
)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_TTL_S = 6 * 3600.0
KEV_RETRY_S = 120.0  # after a failed download, do not retry on every request

_KEV_LOCK = threading.Lock()
_KEV: dict = {"index": None, "expires": 0.0, "retry_at": 0.0, "count": 0}


def reset_kev() -> None:
    with _KEV_LOCK:
        _KEV.update(index=None, expires=0.0, retry_at=0.0, count=0)


def _kev_index(timeout: float) -> dict | None:
    """CVE id -> KEV row, from memory when fresh. None when the catalog cannot be fetched."""
    with _KEV_LOCK:
        now = time.monotonic()
        if _KEV["index"] is not None and now < _KEV["expires"]:
            return _KEV["index"]
        if now < _KEV["retry_at"]:
            return _KEV["index"]  # stale copy (or None) until the retry window passes
        try:
            payload = _dict(_http(KEV_URL, timeout=timeout))
        except Exception:
            _KEV["retry_at"] = time.monotonic() + KEV_RETRY_S
            raise
        rows = [_dict(r) for r in _list(payload.get("vulnerabilities"))]
        index = {str(r.get("cveID") or "").upper(): r for r in rows if r.get("cveID")}
        if not index:
            _KEV["retry_at"] = time.monotonic() + KEV_RETRY_S
            raise ValueError("empty KEV catalog")
        _KEV.update(index=index, expires=time.monotonic() + KEV_TTL_S, retry_at=0.0, count=len(index))
        return index


def _cvss(metrics: dict) -> dict:
    """Best CVSS entry: newest version first, the NVD (Primary) score before a CNA (Secondary) one."""
    for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = [_dict(e) for e in _list(metrics.get(version))]
        if not entries:
            continue
        entries.sort(key=lambda e: e.get("type") != "Primary")
        data = _dict(entries[0].get("cvssData"))
        score = data.get("baseScore")
        if isinstance(score, (int, float)):
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity") or ""
            return {"cvss": float(score), "cvss_severity": str(severity).lower(), "cvss_version": str(data.get("version") or ""),
                    "vector": str(data.get("vectorString") or ""), "attack_vector": str(data.get("attackVector") or data.get("accessVector") or "")}
    return {}


def nvd(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "NVD"
    link = "https://nvd.nist.gov/vuln/detail/" + value
    headers = {"apiKey": key} if key else {}
    try:
        payload = _dict(_http(NVD_URL + urllib.parse.quote(value), timeout=timeout, headers=headers))
    except _HttpStatus as exc:
        if exc.code == 404:
            return SourceResult(name, NOT_SEEN, "not in NVD", 0, link, True)
        if exc.code in (403, 429) and not key:
            return SourceResult(name, ERROR, "rate limited (keyless NVD limit, about 5 requests per 30 s)", 0, link, True)
        raise
    vulns = _list(payload.get("vulnerabilities"))
    if not vulns:
        return SourceResult(name, NOT_SEEN, "not in NVD (reserved, rejected or mistyped id)", 0, link, True)
    cve = _dict(_dict(vulns[0]).get("cve"))
    data: dict = {"status": str(cve.get("vulnStatus") or "")}
    data.update(_cvss(_dict(cve.get("metrics"))))
    for item in _list(cve.get("descriptions")):
        item = _dict(item)
        if item.get("lang") == "en" and item.get("value"):
            data["description"] = str(item["value"]).strip()
            break
    if cve.get("published"):
        data["first_seen"] = str(cve["published"])[:10]
    if cve.get("lastModified"):
        data["last_seen"] = str(cve["lastModified"])[:10]
    cwes = []
    for weakness in _list(cve.get("weaknesses")):
        for desc in _list(_dict(weakness).get("description")):
            text = str(_dict(desc).get("value") or "")
            if text.startswith("CWE-") and text not in cwes:
                cwes.append(text)
    data["cwes"] = cwes[:3]
    refs: list[str] = []
    for tag_wanted in ("Patch", "Vendor Advisory", "Mitigation"):
        for ref in _list(cve.get("references")):
            ref = _dict(ref)
            url = str(ref.get("url") or "")
            if url and tag_wanted in _list(ref.get("tags")) and url not in refs:
                refs.append(url)
    data["patch_refs"] = refs[:3]
    for field in ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName"):
        if cve.get(field):
            data[field] = str(cve[field])
    if "cvss" not in data:
        return SourceResult(name, HIT, "record found, no CVSS score yet", 0, link, True, data)
    score = data["cvss"]
    detail = f"CVSS {score:.1f} {data['cvss_severity'] or ''}".rstrip()
    if data.get("attack_vector"):
        detail += f", {data['attack_vector'].lower()} attack vector"
    if cwes:
        detail += ", " + cwes[0]
    severity = 2 if score >= 9.0 else 1 if score >= 7.0 else 0
    return SourceResult(name, HIT if score >= 7.0 else CLEAN, detail, severity, link, True, data)


def epss(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "FIRST EPSS"
    link = "https://www.first.org/epss/"
    payload = _dict(_http(EPSS_URL + urllib.parse.quote(value), timeout=timeout))
    rows = [_dict(r) for r in _list(payload.get("data"))]
    if not rows:
        return SourceResult(name, NOT_SEEN, "no EPSS score", 0, link, True)
    row = rows[0]
    try:
        probability = float(row.get("epss"))
        percentile = float(row.get("percentile") or 0.0)
    except (TypeError, ValueError):
        raise ValueError("bad EPSS row") from None
    data = {"epss": probability, "percentile": percentile, "scored": str(row.get("date") or "")}
    detail = f"EPSS {probability:.2f}, {percentile * 100:.0f}th percentile: {probability * 100:.0f}% chance of exploitation in 30 days"
    if probability >= 0.5:
        return SourceResult(name, HIT, detail, 3, link, True, data)
    if probability >= 0.1:
        return SourceResult(name, HIT, detail, 2, link, True, data)
    return SourceResult(name, CLEAN, detail, 0, link, True, data)


def kev(kind: str, value: str, key: str, timeout: float) -> SourceResult:
    name = "CISA KEV"
    link = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + value
    index = _kev_index(timeout)
    if index is None:
        raise TimeoutError("KEV catalog unavailable")
    row = index.get(value.upper())
    if not row:
        return SourceResult(name, CLEAN, f"not in the catalog ({len(index)} entries)", 0, link, True)
    data = {"kev": True, "date_added": str(row.get("dateAdded") or ""), "due": str(row.get("dueDate") or ""),
            "required_action": str(row.get("requiredAction") or ""), "ransomware": str(row.get("knownRansomwareCampaignUse") or ""),
            "product": " ".join(str(row.get(k) or "") for k in ("vendorProject", "product")).strip(),
            "name": str(row.get("vulnerabilityName") or "")}
    if data["date_added"]:
        data["first_seen"] = data["date_added"]
    detail = f"exploited in the wild, added {data['date_added'] or 'unknown date'}"
    if data["ransomware"].lower() == "known":
        detail += ", used in ransomware campaigns"
    return SourceResult(name, HIT, detail, 3, link, True, data)


# ---------------------------------------------------------------- verdict


def _facts(report: IntelReport) -> dict:
    by = {r.provider: r for r in report.results}
    nvd_r, epss_r, kev_r = by.get("NVD"), by.get("FIRST EPSS"), by.get("CISA KEV")
    nvd_d = nvd_r.data if nvd_r and nvd_r.status in (HIT, CLEAN) else {}
    epss_d = epss_r.data if epss_r and epss_r.status in (HIT, CLEAN) else {}
    kev_d = kev_r.data if kev_r and kev_r.status == HIT else {}
    if not kev_d and nvd_d.get("cisaExploitAdd"):
        # KEV download failed or timed out; NVD mirrors the KEV fields on the CVE record.
        kev_d = {"kev": True, "date_added": nvd_d["cisaExploitAdd"], "due": nvd_d.get("cisaActionDue", ""),
                 "required_action": nvd_d.get("cisaRequiredAction", ""), "via": "NVD"}
    reached = any(r.status in _CONSULTED for r in report.results)
    return {"nvd": nvd_d, "epss": epss_d, "kev": kev_d, "known": bool(nvd_d or epss_d or kev_d), "reached": reached}


def aggregate(report: IntelReport) -> None:
    facts = _facts(report)
    cvss = facts["nvd"].get("cvss")
    probability = facts["epss"].get("epss")
    in_kev = bool(facts["kev"])
    reasons = []
    if in_kev:
        reasons.append("in CISA KEV" + (" (via NVD)" if facts["kev"].get("via") else ""))
    if probability is not None:
        reasons.append(f"EPSS {probability:.2f}")
    if cvss is not None:
        reasons.append(f"CVSS {cvss:.1f}")
    c, p = cvss or 0.0, probability or 0.0
    if not facts["known"]:
        report.verdict, report.score = "unknown", 0
        report.summary = "No CVE source knows this id." if facts["reached"] else "No CVE source could be reached."
        return
    if in_kev or p >= 0.5:
        report.verdict = "critical-priority"
        report.score = 90 + (5 if in_kev else 0) + (5 if p >= 0.5 else 0)
    elif c >= 9.0 or p >= 0.1:
        report.verdict, report.score = "high-priority", max(70, min(89, round(max(c * 9, 70 + p * 19))))
    elif c >= 7.0:
        report.verdict, report.score = "medium-priority", max(40, min(69, round(c * 7)))
    elif cvss is None:
        report.verdict, report.score = "unscored", 30
        reasons.append("no CVSS score from NVD yet")
    else:
        report.verdict, report.score = "low-priority", min(39, round(c * 4))
    report.summary = ", ".join(reasons) + "."


def bottom_line(report: IntelReport) -> str:
    facts = _facts(report)
    cve = report.ioc
    kev_d, nvd_d, epss_d = facts["kev"], facts["nvd"], facts["epss"]
    what = ""
    if nvd_d.get("description"):
        text = nvd_d["description"]
        what = " " + (text if len(text) <= 220 else text[:217].rsplit(" ", 1)[0] + "...")
    if report.verdict == "critical-priority":
        if kev_d:
            why = f"is exploited in the wild (CISA KEV since {kev_d.get('date_added') or 'an unknown date'})"
        else:
            why = f"has a {epss_d.get('epss', 0) * 100:.0f}% chance of exploitation in the next 30 days (EPSS)"
        return f"`{cve}` {why}. Patch it before anything else.{what}"
    if report.verdict == "high-priority":
        return f"`{cve}` is severe ({report.summary.rstrip('.')}) but not known to be exploited. Patch within days.{what}"
    if report.verdict == "medium-priority":
        return f"`{cve}` is rated high by CVSS but exploitation looks unlikely right now. Patch on your normal cycle.{what}"
    if report.verdict == "low-priority":
        return f"`{cve}` is low risk ({report.summary.rstrip('.')}). Patch when convenient.{what}"
    if report.verdict == "unscored":
        return (f"`{cve}` has no CVSS score from NVD yet and is not known to be exploited. Check the vendor advisory "
                f"for severity before you schedule it.{what}")
    if not facts["reached"]:
        return f"We could not reach NVD, FIRST EPSS or CISA KEV for `{cve}`, so we have no verdict. Try again shortly."
    return f"No CVE source knows `{cve}`. Check the id; it may be reserved, rejected or mistyped."


def patch_guidance(report: IntelReport) -> list[str]:
    facts = _facts(report)
    kev_d, nvd_d = facts["kev"], facts["nvd"]
    if not facts["known"]:
        if not facts["reached"]:
            return ["Retry in a minute, or read the record directly: "
                    f"<https://nvd.nist.gov/vuln/detail/{report.ioc}>"]
        return ["Confirm the CVE id with the vendor advisory or scanner that reported it."]
    steps = []
    refs = nvd_d.get("patch_refs") or []
    if refs:
        steps.append(f"Apply the vendor fix: <{refs[0]}>")
    else:
        steps.append(f"Apply the vendor fix listed on the NVD record: <https://nvd.nist.gov/vuln/detail/{report.ioc}>")
    product = kev_d.get("product") or ""
    steps.append("Find every affected " + (f"{product} " if product else "") + "install in your asset inventory, SBOM "
                 "and scanner results, and patch internet-facing systems first.")
    if kev_d:
        action = kev_d.get("required_action") or ""
        if action:
            short = action if len(action) <= 200 else action[:197].rsplit(" ", 1)[0] + "..."
            steps.append("CISA required action: " + short)
        steps.append("It is exploited in the wild, so also hunt for compromise on hosts that were exposed before the patch"
                     + (f" (CISA federal due date {kev_d['due']})." if kev_d.get("due") else "."))
    elif report.verdict == "high-priority":
        steps.append("If you cannot patch this week, restrict network access to the affected service.")
    return steps
