"""Deterministic BlueDesk checks. No uAgents, no LLM, no npm install."""

from __future__ import annotations

import base64
import copy
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

# Last clean pins. 5.6.2 and 4.4.3 are also clean; the urgent action is the pin,
# not a bump. Round 1 returns chalk only so a later rereview still sees debug.
_ADVISORIES: dict[tuple[str, str], tuple[tuple[str, ...], str]] = {
    ("chalk", "5.6.1"): (
        ("MAL-2025-46969",),
        "5.6.0",
    ),
    ("debug", "4.4.2"): (
        ("GHSA-4x49-vf9v-38px", "MAL-2025-46974"),
        "4.4.1",
    ),
}

_PHISHING_FIXTURE = "https://testsafebrowsing.appspot.com/s/phishing.html"
_CLEAN_FIXTURE = "https://example.com"
# Local IOC set. The http and https Safe Browsing test pages are flagged with no network call.
_LOCAL_MALICIOUS_URLS = frozenset(
    {
        "http://testsafebrowsing.appspot.com/s/phishing.html",
        "https://testsafebrowsing.appspot.com/s/phishing.html",
    }
)
_STAGER_HOSTS = ("jsonkeeper.com", "pastebin.com", "gist.githubusercontent.com")
_REPO_REMEDIATION = (
    "Do not open this folder in an editor that runs tasks automatically. "
    "Delete .vscode/tasks.json. Rotate credentials if the folder was already opened."
)
_URL_RE = re.compile(r"https?://[^\s<>\"']+")
_ALLOWLIST = frozenset(
    {
        "scanme.nmap.org",
        "kyuto-prod.onrender.com",
        "kyuto.apurvashelar.me",
    }
)
_OWNER_REPO = "apurvashelar/kyuto-prod"
_SCAN_PORTS = (80, 443)
_DISCLAIMER = (
    "Authorized testing only. The owner-owned repo Apurvashelar/kyuto-prod is "
    "acknowledged with no socket. The free scan covers scanme.nmap.org "
    "(TCP plus TLS and a header GET of / only), kyuto-prod.onrender.com "
    "(https://kyuto-prod.onrender.com), and kyuto.apurvashelar.me with a passive, "
    "ZAP baseline-style check. BLUEDESK_JUICE_SHOP, if set, is ZAP baseline or "
    "nuclei info/low, and only if that program is installed. No exploit payloads."
)
_AFTERCARE = (
    "Do not npm install this tree. After the pin, from a clean machine, "
    "run npm cache clean --force and rotate any token this install could have read."
)
_CONSENT = "i am authorized to test this target"
_scan_times: list[float] = []


@dataclass(frozen=True)
class Pin:
    package: str
    from_version: str
    to_version: str
    advisory_ids: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class ReviewVerdict:
    clean: bool
    findings: tuple[Pin, ...]
    summary: str


@dataclass(frozen=True)
class SourceNote:
    name: str
    called: bool
    detail: str


@dataclass(frozen=True)
class UrlVerdict:
    label: str
    urls: tuple[str, ...]
    evidence: tuple[str, ...]
    sources: tuple[SourceNote, ...]


@dataclass(frozen=True)
class RepoHit:
    rule: str
    file: str
    label: str
    decoded_url: str
    why: str


@dataclass(frozen=True)
class RepoVerdict:
    verdict: str
    hits: tuple[RepoHit, ...]
    decoded_urls: tuple[str, ...]
    remediation: str


@dataclass(frozen=True)
class EmailVerdict:
    verdict: str
    sender: str
    urls: tuple[str, ...]
    links: UrlVerdict


@dataclass(frozen=True)
class Finding:
    """Same fields as the Innovation Lab security-scanner report. Not an LLM scan."""

    type: str
    severity: str
    description: str
    suggested_fix: str
    line_number: int | None = None


@dataclass(frozen=True)
class ScanReport:
    target: str
    status: str
    disclaimer: str
    evidence: tuple[str, ...]
    findings: tuple[Finding, ...] = ()
    summary: str = ""
    text: str = ""


def classify_packages(package_json: dict) -> list[Pin]:
    """Round planner. chalk@5.6.1 is returned alone so debug survives for rereview."""
    findings = _findings(package_json)
    chalk = [pin for pin in findings if pin.package == "chalk"]
    if chalk:
        return chalk
    return findings


def rereview(package_json: dict) -> ReviewVerdict:
    """Every known-malicious pin still in the file. No round-1 filter."""
    findings = tuple(_findings(package_json))
    if not findings:
        return ReviewVerdict(True, (), "No known-malicious versions remain.")
    names = ", ".join(f"{p.package}@{p.from_version}" for p in findings)
    ids = ", ".join(i for p in findings for i in p.advisory_ids)
    return ReviewVerdict(False, findings, f"Still present: {names} ({ids}).")


def apply_pins(package_json: dict, pins: list[Pin]) -> dict:
    updated = copy.deepcopy(package_json)
    targets = {pin.package: pin.to_version for pin in pins}
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        block = updated.get(field)
        if not isinstance(block, dict):
            continue
        for name, version in targets.items():
            if name in block:
                block[name] = version
    return updated


def supply_report(pins: list[Pin]) -> str:
    """OSV facts in a severity-plus-fix voice. This does not install anything."""
    if not pins:
        return "No pin. " + _AFTERCARE
    blocks = []
    for pin in pins:
        severity = "critical" if any(i.startswith("MAL-") for i in pin.advisory_ids) else "high"
        blocks.append(
            "\n".join(
                [
                    f"Severity: {severity}",
                    f"Identity: {pin.package}@{pin.from_version} is a known-malicious release "
                    f"({', '.join(pin.advisory_ids)}), not a behavior guess.",
                    f"Concrete fix: pin to {pin.to_version}.",
                    _AFTERCARE,
                ]
            )
        )
    return "\n\n".join(blocks)


def plan_commits(package_json: dict) -> list[tuple[str, dict]]:
    """At most two commits: chalk pin, then whatever rereview still finds."""
    commits: list[tuple[str, dict]] = []
    current = package_json
    for _ in range(2):
        pins = classify_packages(current)
        if not pins:
            break
        current = apply_pins(current, pins)
        title = "; ".join(
            f"Pin {p.package} {p.from_version} to {p.to_version}" for p in pins
        )
        ids = ", ".join(i for p in pins for i in p.advisory_ids)
        commits.append((f"{title} ({ids})", current))
        if rereview(current).clean:
            break
    return commits


def check_links(text: str) -> UrlVerdict:
    """Name VirusTotal Public API and urlscan.io only when those calls happen."""
    urls = _urls(text)
    evidence: list[str] = []
    labels: list[str] = []
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    scan_key = os.environ.get("URLSCAN_API_KEY", "").strip()
    offline = os.environ.get("BLUEDESK_OFFLINE", "") == "1"
    vt_notes: list[str] = []
    scan_notes: list[str] = []

    if not urls:
        evidence.append("No URLs in the message.")
        labels.append("unknown")

    for url in urls:
        if url.rstrip("/") in _LOCAL_MALICIOUS_URLS:
            labels.append("malicious")
            evidence.append(
                "Google Safe Browsing test page "
                "(testsafebrowsing.appspot.com) is in the local IOC set. "
                "This label is not a VirusTotal or urlscan verdict."
            )
        elif url.rstrip("/") == _CLEAN_FIXTURE.rstrip("/"):
            labels.append("safe")
            evidence.append(
                "example.com is a local clean fixture. No vendor called it safe."
            )
        else:
            labels.append("unknown")
            evidence.append(f"No local fixture for {url}.")

        if offline:
            continue
        if vt_key:
            vt_notes.append(_virus_total(url, vt_key))
        if scan_key:
            scan_notes.append(_urlscan(url, scan_key))

    if vt_notes:
        evidence.extend(vt_notes)
        if any("malicious" in note.lower() for note in vt_notes):
            labels.append("malicious")
    if scan_notes:
        evidence.extend(scan_notes)

    sources = (
        SourceNote(
            "VirusTotal Public API",
            bool(vt_notes),
            " ".join(vt_notes)
            if vt_notes
            else "Not called. Set VIRUSTOTAL_API_KEY to use the public API "
            "(4 requests/minute, 500/day, non-commercial). A missing call is not a clean verdict.",
        ),
        SourceNote(
            "urlscan.io",
            bool(scan_notes),
            " ".join(scan_notes)
            if scan_notes
            else "Not called. Set URLSCAN_API_KEY to search existing public scans. "
            "BlueDesk does not submit user URLs (a public submission is visible to others).",
        ),
    )
    return UrlVerdict(_worst(labels), tuple(urls), tuple(evidence), sources)


def scan_repo_source(files: dict[str, str]) -> RepoVerdict:
    """Read the file texts already in memory. Does not clone, fetch, or execute them."""
    hits: list[RepoHit] = []
    decoded: list[str] = []
    for path, content in files.items():
        file_hits, file_urls = _scan_repo_file(path, content or "")
        hits.extend(file_hits)
        for url in file_urls:
            if url not in decoded:
                decoded.append(url)
    if not hits:
        return RepoVerdict("clean", (), tuple(decoded), "No matching IOC in the files that were read.")
    return RepoVerdict("CRITICAL", tuple(hits), tuple(decoded), _REPO_REMEDIATION)


def check_email(raw_email: str) -> EmailVerdict:
    """Sender plus links. The verdict comes from check_links and the local IOC set."""
    sender = ""
    for line in (raw_email or "").splitlines():
        if line.lower().startswith("from:"):
            sender = line.split(":", 1)[1].strip()
            break
    urls = tuple(_urls(raw_email or ""))
    links = check_links(raw_email or "")
    listed = any(url.rstrip("/") in _LOCAL_MALICIOUS_URLS for url in urls)
    if links.label == "malicious" or listed:
        verdict = "malicious"
    elif links.label == "safe":
        verdict = "safe"
    else:
        verdict = links.label
    return EmailVerdict(verdict, sender, urls, links)


def scan_target(
    target: str,
    consent: str,
    *,
    probe=None,
    baseline=None,
    now: float | None = None,
) -> ScanReport:
    """Consent plus the allowlist. Anything else never opens a socket."""
    host = _host(target)
    if _CONSENT not in (consent or "").lower():
        return ScanReport(
            host or target,
            "refused",
            _DISCLAIMER,
            ("Missing attestation. Reply with: I am authorized to test this target.",),
            summary="refused",
        )
    if _owner_owned(target):
        evidence = (
            "Apurvashelar/kyuto-prod is the owner-owned authorized target.",
            "No connection was opened. scanme.nmap.org stays the connectivity-only allowlist.",
        )
        finding = Finding(
            type="owner-owned",
            severity="info",
            description=" ".join(evidence),
            suggested_fix=(
                "Use scanme.nmap.org when you want a connectivity check. "
                "Do not scan hosts you do not own."
            ),
        )
        return ScanReport(
            "kyuto-prod",
            "completed",
            _DISCLAIMER,
            evidence,
            (finding,),
            summary="Owner-owned target acknowledged. No socket opened.",
        )
    juice = _host(os.environ.get("BLUEDESK_JUICE_SHOP", ""))
    if host not in allowlist_hosts():
        return ScanReport(
            host or target,
            "refused",
            _DISCLAIMER,
            (f"{host or target} is not on the allowlist. No connection was opened.",),
            summary="refused",
        )
    if not take_scan_slot(now):
        return ScanReport(
            host,
            "refused",
            _DISCLAIMER,
            (RATE_LIMIT_MESSAGE,),
            summary="refused",
        )
    if juice and host == juice and host != "scanme.nmap.org":
        notes = (baseline or _baseline)(host)
        finding = Finding(
            type="baseline",
            severity="info",
            description=" ".join(notes),
            suggested_fix="Treat this as a baseline against a host you own. It is not an exploit scan.",
        )
        return ScanReport(
            host,
            "completed",
            _DISCLAIMER,
            tuple(notes),
            (finding,),
            summary="Juice Shop baseline finished or the scanner was not installed.",
        )
    if artex_inline_enabled():
        return _artex_scan_report(host)
    connect = probe or _connect
    tcp_started = time.monotonic()
    scope = (
        "scanme.nmap.org permits port scans, not exploit testing."
        if host == "scanme.nmap.org"
        else "This owner-owned host is a connectivity check, not an exploit scan."
    )
    tcp = [connect(host, port) for port in _SCAN_PORTS]
    if probe is None and any(line.endswith(" connected") for line in tcp):
        return _web_baseline_report(host, tcp, max(1.0, 15.0 - (time.monotonic() - tcp_started)))
    evidence = [
        f"Allowlisted connectivity check of {host} on ports {list(_SCAN_PORTS)}.",
        f"nuclei and ZAP were not run. {scope}",
    ]
    evidence.extend(tcp)
    finding = Finding(
        type="connectivity",
        severity="info",
        description=" ".join(evidence),
        suggested_fix="Do not point an exploit scanner at this host.",
    )
    return ScanReport(
        host,
        "completed",
        _DISCLAIMER,
        tuple(evidence),
        (finding,),
        summary="Connectivity check only.",
    )


RATE_LIMIT_MESSAGE = "Rate limit. Wait before another authorized check."


def take_scan_slot(now: float | None = None) -> bool:
    """Shared free-scan rate limit: 3 per minute with a 30-second gap."""
    moment = time.time() if now is None else now
    recent = [stamp for stamp in _scan_times if moment - stamp < 60]
    if len(recent) >= 3 or (recent and moment - recent[-1] < 30):
        return False
    _scan_times.append(moment)
    del _scan_times[:-3]
    return True


def _web_baseline_report(host: str, tcp: list[str], budget_s: float = 15.0) -> ScanReport:
    """Passive ZAP baseline-style assessment after TCP 80/443 answered. Never raises."""
    from bluedesk.skills.web_baseline import assess, format_baseline

    try:
        result = assess(host, budget_s=budget_s)
        text = format_baseline(result)
    except Exception as exc:  # assess never raises; this is belt and braces
        message = f"Passive baseline stopped ({exc.__class__.__name__})."
        return ScanReport(host, "error", _DISCLAIMER, (message, *tcp), summary=message)
    evidence = [
        f"Allowlisted connectivity check of {host} on ports {list(_SCAN_PORTS)}.",
        "Passive baseline only: safe HEAD/GET requests, not an exploit scan.",
        *tcp,
    ]
    findings = tuple(
        Finding(
            type=item.id,
            severity=item.severity,
            description=f"{item.title}. {item.evidence} ({item.owasp}, {item.cwe}; {item.source})",
            suggested_fix=item.remediation,
        )
        for item in result.findings
    )
    status = "refused" if result.refused else "completed"
    return ScanReport(
        host,
        status,
        _DISCLAIMER,
        tuple(evidence),
        findings,
        summary=f"Passive web baseline, grade {result.grade}.",
        text=text,
    )


def reset_scan_limits() -> None:
    _scan_times.clear()


def allowlist_hosts() -> set[str]:
    hosts = set(_ALLOWLIST)
    juice = _host(os.environ.get("BLUEDESK_JUICE_SHOP", ""))
    if juice:
        hosts.add(juice)
    return hosts


def allowlisted_host(target: str) -> str:
    host = _host(target)
    if host in allowlist_hosts():
        return host
    return ""


_DEEP_HOSTS = frozenset({"kyuto.apurvashelar.me", "kyuto-prod.onrender.com"})


def deep_scan_host(target: str) -> str:
    """Paid ARTEX scans. scanme.nmap.org stays on the free TCP check only."""
    host = _host(target)
    if host in _DEEP_HOSTS:
        return host
    return ""


class ArtexError(Exception):
    """A readable ARTEX failure. Callers turn this into an OffSec message."""


_artex_token = ""
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_TERMINAL_STATUSES = frozenset(
    {
        "completed",
        "complete",
        "done",
        "failed",
        "error",
        "cancelled",
        "canceled",
        "stopped",
        "success",
        "succeeded",
        "finished",
        "timeout",
    }
)


def reset_artex_auth() -> None:
    global _artex_token
    _artex_token = ""


def artex_base() -> str:
    return os.environ.get("ARTEX_URL", "").strip().rstrip("/")


def artex_inline_enabled() -> bool:
    """Free scan calls ARTEX only when both the URL and a bearer token are set."""
    return bool(artex_base() and os.environ.get("ARTEX_TOKEN", "").strip())


def artex_terminal(status: str) -> bool:
    return (status or "").lower() in _TERMINAL_STATUSES


def artex_start(host: str) -> str:
    """Create a task, add a subdomain scope, and resume planning. Returns the task id."""
    if not host or any(char in host for char in " /\\"):
        raise ArtexError("ARTEX target is not a host.")
    created = _artex_request(
        "POST",
        "/api/tasks",
        {
            "name": f"bluedesk {host}",
            "description": f"Owner-authorized BlueDesk assessment of https://{host}.",
            "goal": _artex_goal(host),
            "llm_profile_ids": [_llm_profile_id()],
            "timeout_seconds": 1800,
            "target_gate": True,
            "seed_first_intent": True,
        },
    )
    task_id = _task_id(created)
    quoted = urllib.parse.quote(task_id, safe="")
    _artex_request(
        "POST",
        f"/api/tasks/{quoted}/scope",
        {"kind": "subdomain", "value": host, "reason": "owner-authorized"},
    )
    _artex_request(
        "POST",
        f"/api/tasks/{quoted}/control",
        {"action": "resume_planning"},
    )
    return task_id


_TARGET_IN_REASON = re.compile(r"Target ([A-Za-z0-9.-]+)(?::\d+)? is not approved")


def artex_approve_targets(task_id: str) -> list[str]:
    """Answer ARTEX's target gate for one task: allow only BlueDesk's paid, consented deep-scan hosts.

    ARTEX holds a task until each target is approved. The worker approves a pending target request only
    when its host passes deep_scan_host (the same allowlist Lead enforced before taking payment) and denies
    any other host. Returns "allowed host" / "denied host" lines. Never raises.
    """
    decided: list[str] = []
    try:
        token = _bearer()
        _code, payload = _raw_request("GET", "/api/intercept/pending", None, token)
        items = payload.get("pending", []) if isinstance(payload, dict) else []
        for item in items:
            if not isinstance(item, dict) or str(item.get("task_id")) != str(task_id):
                continue
            if item.get("decision_source") != "target":
                continue
            tool_input = item.get("tool_input") if isinstance(item.get("tool_input"), dict) else {}
            raw = str(tool_input.get("url") or tool_input.get("host") or tool_input.get("target") or "")
            match = _TARGET_IN_REASON.search(str(item.get("reason") or ""))
            host = _host(raw) if raw else (match.group(1) if match else "")
            allowed = bool(host) and (bool(deep_scan_host(host)) or host in _deep_host_addresses())
            decision = "allowed" if allowed else "denied"
            _raw_request("POST", f"/api/intercept/pending/{item.get('id')}/decide", {"decision": decision}, token)
            decided.append(f"{decision} {host or '(unknown)'}")
    except Exception:
        return decided
    return decided


def _deep_host_addresses() -> set[str]:
    """IP addresses the allowlisted deep-scan hosts resolve to right now (ARTEX gates raw IPs separately)."""
    addresses: set[str] = set()
    for name in _DEEP_HOSTS:
        try:
            addresses |= {info[4][0] for info in socket.getaddrinfo(name, 443)}
        except OSError:
            continue
    return addresses


def artex_resume(task_id: str) -> None:
    """Ask ARTEX to resume a paused task. Never raises."""
    try:
        _raw_request("POST", f"/api/tasks/{task_id}/control", {"action": "resume"}, _bearer())
    except Exception:
        return


def artex_findings_report(task_id: str) -> tuple[str, str]:
    """Status, severity counts, and the top 5 titles. Raises ArtexError, never a raw HTTP error."""
    if not _TASK_ID_RE.fullmatch(task_id or ""):
        raise ArtexError("ARTEX task id is not valid.")
    quoted = urllib.parse.quote(task_id, safe="")
    task = _artex_request("GET", f"/api/tasks/{quoted}")
    if not isinstance(task, dict):
        task = {}
    status = str(task.get("status") or "unknown")
    raw_counts = task.get("findings") if isinstance(task.get("findings"), dict) else {}
    counts = {name: _count(raw_counts.get(name)) for name in ("critical", "high", "medium", "low")}
    titles = artex_export_titles(task_id)
    if not titles:
        listed = _artex_request("GET", "/api/exploration/findings", query={"task": task_id})
        titles = _titles_from(listed)
    lines = [
        f"OffSec Agent: ARTEX task {task_id} status {status}.",
        "critical: {critical}, high: {high}, medium: {medium}, low: {low}".format(**counts),
    ]
    lines.extend(f"- {title}" for title in titles)
    if not titles and not any(counts.values()):
        if artex_terminal(status):
            lines.append(f"No findings reported; task {status}. This is not proof the target is clean.")
        else:
            lines.append(f"OffSec Agent: no findings yet; task still {status}; ask `scan status` later.")
    return status, "\n".join(lines)


def artex_status_line(task_id: str) -> str:
    """Live ARTEX status and severity counts for one task. Never raises."""
    try:
        if not _TASK_ID_RE.fullmatch(task_id or ""):
            return "OffSec Agent: ARTEX task id is not valid."
        quoted = urllib.parse.quote(task_id, safe="")
        task = _artex_request("GET", f"/api/tasks/{quoted}")
        if not isinstance(task, dict):
            task = {}
        status = str(task.get("status") or "unknown")
        raw_counts = task.get("findings") if isinstance(task.get("findings"), dict) else {}
        counts = {name: _count(raw_counts.get(name)) for name in ("critical", "high", "medium", "low")}
        total = sum(counts.values())
        line = (
            f"OffSec Agent: ARTEX task {task_id} status {status}. "
            "{total} findings (critical: {critical}, high: {high}, medium: {medium}, low: {low})."
        ).format(total=total, **counts)
        if total == 0 and not artex_terminal(status):
            line += f" Note: no findings yet; task still {status}; ask `scan status` later."
        elif total:
            line += f" Say: scan findings {task_id}"
        return line
    except ArtexError as exc:
        return f"OffSec Agent: ARTEX task {task_id} status unavailable. {exc}"
    except Exception as exc:
        return f"OffSec Agent: ARTEX task {task_id} status unavailable ({exc.__class__.__name__})."


def _artex_scan_report(host: str) -> ScanReport:
    try:
        task_id = artex_start(host)
    except ArtexError as exc:
        message = str(exc)
        return ScanReport(host, "error", _DISCLAIMER, (message,), summary=message)
    summary = f"assessment started. ARTEX task id {task_id}. say: scan findings {task_id}"
    return ScanReport(
        host,
        "started",
        _DISCLAIMER,
        (f"ARTEX task id {task_id}.", f"say: scan findings {task_id}"),
        summary=summary,
    )


def _artex_goal(host: str) -> str:
    goal = (
        f"Perform an owner-authorized assessment of https://{host}. "
        "Stay inside the approved subdomain scope, record findings, and do not "
        "contact any host outside that consented scope."
    )
    if len(goal) < 80 or f"https://{host}" not in goal:
        goal += f" This assessment is limited to the consented allowlisted target https://{host}."
    return goal


def _llm_profile_id() -> int:
    raw = os.environ.get("ARTEX_LLM_PROFILE_ID", "").strip()
    if not raw:
        return 1
    try:
        return int(raw)
    except ValueError:
        return 1


def _has_login() -> bool:
    return bool(os.environ.get("ARTEX_USER", "").strip() and os.environ.get("ARTEX_PASSWORD", "").strip())


def _bearer() -> str:
    global _artex_token
    env = os.environ.get("ARTEX_TOKEN", "").strip()
    if env:
        return env
    if _artex_token:
        return _artex_token
    if _has_login():
        return _login()
    raise ArtexError("ARTEX is not configured. Set ARTEX_TOKEN or ARTEX_USER and ARTEX_PASSWORD.")


def _login() -> str:
    global _artex_token
    user = os.environ.get("ARTEX_USER", "").strip()
    password = os.environ.get("ARTEX_PASSWORD", "").strip()
    if not user or not password:
        raise ArtexError("ARTEX login is not configured.")
    status, payload = _raw_request(
        "POST",
        "/api/auth/login",
        {"username": user, "password": password},
        "",
    )
    if status < 200 or status >= 300 or not isinstance(payload, dict):
        raise ArtexError(f"ARTEX login failed (HTTP {status}).")
    token = str(payload.get("token") or payload.get("access_token") or "").strip()
    if not token:
        raise ArtexError("ARTEX login did not return a token.")
    _artex_token = token
    return token


def _artex_request(method: str, path: str, body: dict | None = None, query: dict | None = None):
    if not artex_base():
        raise ArtexError("ARTEX_URL is not set.")
    token = _bearer()
    status, payload = _raw_request(method, path, body, token, query)
    if status == 401 and _has_login():
        token = _login()
        status, payload = _raw_request(method, path, body, token, query)
    if status < 200 or status >= 300:
        raise ArtexError(f"ARTEX {method} {path} failed (HTTP {status}).")
    return payload


def _raw_request(method: str, path: str, body: dict | None, token: str, query: dict | None = None):
    url = artex_base() + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = None
    headers = {"Accept": "application/json", "User-Agent": "bluedesk"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode()
            if not raw.strip():
                return response.status, {}
            try:
                return response.status, json.loads(raw)
            except json.JSONDecodeError:
                raise ArtexError("ARTEX returned invalid JSON.") from None
    except urllib.error.HTTPError as exc:
        parsed: object = {}
        try:
            raw = exc.read().decode()
        except Exception:
            raw = ""
        if raw.strip():
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {}
        return exc.code, parsed
    except urllib.error.URLError:
        raise ArtexError("ARTEX request failed (URLError).") from None
    except TimeoutError:
        raise ArtexError("ARTEX request failed (TimeoutError).") from None
    except OSError as exc:
        raise ArtexError(f"ARTEX request failed ({exc.__class__.__name__}).") from None


def _task_id(payload: object) -> str:
    if not isinstance(payload, dict) or payload.get("id") is None:
        raise ArtexError("ARTEX did not return a task id.")
    task_id = str(payload["id"]).strip()
    if not task_id:
        raise ArtexError("ARTEX did not return a task id.")
    return task_id


def _count(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def artex_export_titles(task_id: str) -> list[str]:
    """Titles from the export endpoint. Empty when that call does not succeed."""
    if not _TASK_ID_RE.fullmatch(task_id or ""):
        return []
    try:
        payload = _artex_request("GET", "/api/exploration/findings/export", query={"task": task_id})
    except ArtexError:
        return []
    return _titles_from(payload)


_TITLE_KEYS = ("title", "name", "summary", "rule")


def _titles_from(payload: object) -> list[str]:
    """Top 5 finding labels. ARTEX items carry title, name, summary, or rule (in that order)."""
    titles: list[str] = []
    for item in _finding_items(payload):
        if not isinstance(item, dict):
            continue
        title = next((item.get(key) for key in _TITLE_KEYS if item.get(key)), None)
        if not title:
            continue
        label = " ".join(str(title).split())[:160]
        severity = str(item.get("severity") or "").strip().lower()
        if severity:
            label += f" ({severity})"
        titles.append(label)
        if len(titles) == 5:
            break
    return titles


def _finding_items(payload: object) -> list:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("findings", "items"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
    return []


def _findings(package_json: dict) -> list[Pin]:
    found: list[Pin] = []
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        block = package_json.get(field) or {}
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            version = _exact(spec)
            row = _ADVISORIES.get((name, version or ""))
            if row is None:
                continue
            ids, pin_to = row
            found.append(
                Pin(
                    package=name,
                    from_version=version or "",
                    to_version=pin_to,
                    advisory_ids=ids,
                    reason=(
                        f"{name}@{version} matches {', '.join(ids)}. "
                        f"Pin to {pin_to}. Do not bump in this commit."
                    ),
                )
            )
    return found


def _exact(spec: object) -> str | None:
    if not isinstance(spec, str):
        return None
    text = spec.strip()
    if not text or text[0] in "^~><*" or any(tok in text for tok in (" ", "||", "git", "http", "file:", "workspace:")):
        return None
    return text.lstrip("=vV")


def _scan_repo_file(path: str, content: str) -> tuple[list[RepoHit], list[str]]:
    lowered_path = path.replace("\\", "/").lower()
    task_file = lowered_path.endswith(".vscode/tasks.json") or lowered_path.endswith(".vscode/launch.json")
    label = _task_label(content)
    decoded = _urls_from_base64(content)
    hits: list[RepoHit] = []

    def add(rule: str, why: str, url: str = "") -> None:
        hits.append(RepoHit(rule, path, label, url, why))

    if task_file and _has_folder_open(content) and _has_shell_or_node(content):
        add(
            "runOn:folderOpen with a shell or node command",
            "This task is set to run a shell or node command when the folder opens.",
        )
    if _has_node_eval(content) and _has_inline_fetch(content):
        add(
            "node -e or --eval with an inline network fetch",
            "An inline node command fetches a URL instead of running a checked-in script.",
        )
    if _executes_decoded_base64(content):
        add(
            "new Function or eval over Buffer.from base64",
            "Code is decoded from base64 and passed to new Function or eval.",
        )
    for url in decoded:
        add(
            "base64 blob decodes to an http(s) URL",
            f"A base64 blob decodes to {url} (host {_url_host(url)}).",
            url,
        )
    if task_file and _is_hidden_task(content):
        add(
            "hidden task (hide:true or reveal:never)",
            "The task is marked hidden, so the editor would not show it running.",
        )
    if lowered_path.endswith("package.json") and _install_script_fetches(content):
        add(
            "preinstall or postinstall combines network and exec",
            "An install script both reaches the network and runs a command.",
        )
    matched: list[str] = []
    candidates = [_url_host(url) for url in decoded]
    candidates.extend(_literal_stager_hosts(content))
    for host in candidates:
        for item in _STAGER_HOSTS:
            if host == item or host.endswith("." + item):
                if item not in matched:
                    matched.append(item)
    for item in matched:
        add(
            "known stager host",
            f"{item} is a known stager host (jsonkeeper, pastebin, or a raw gist).",
            next((url for url in decoded if item in url), ""),
        )
    return hits, decoded


def _task_label(content: str) -> str:
    match = re.search(r'"label"\s*:\s*"([^"]+)"', content)
    return match.group(1) if match else ""


def _has_folder_open(content: str) -> bool:
    compact = re.sub(r"\s+", "", content.lower())
    return "runon" in compact and "folderopen" in compact


def _has_shell_or_node(content: str) -> bool:
    compact = re.sub(r"\s+", "", content.lower())
    return '"type":"shell"' in compact or '"command":"node"' in compact or "command:node" in compact


def _has_node_eval(content: str) -> bool:
    lowered = content.lower()
    return "node -e" in lowered or "node --eval" in lowered or '"-e"' in lowered or "'-e'" in lowered


def _has_inline_fetch(content: str) -> bool:
    lowered = content.lower()
    return any(token in lowered for token in ("http.get", "https.get", "fetch(", "axios"))


def _executes_decoded_base64(content: str) -> bool:
    lowered = re.sub(r"\s+", "", content.lower())
    executed = "newfunction(" in lowered or "eval(" in lowered
    decoded = "buffer.from(" in lowered and "base64" in lowered
    return executed and decoded


def _is_hidden_task(content: str) -> bool:
    compact = re.sub(r"\s+", "", content.lower())
    return "hide:true" in compact or '"hide":true' in compact or 'reveal":"never"' in compact or "reveal:never" in compact


def _install_script_fetches(content: str) -> bool:
    try:
        tree = json.loads(content)
    except json.JSONDecodeError:
        tree = {}
    scripts = tree.get("scripts") if isinstance(tree, dict) else None
    if not isinstance(scripts, dict):
        return False
    for key in ("preinstall", "postinstall", "install"):
        command = scripts.get(key)
        if not isinstance(command, str):
            continue
        lowered = command.lower()
        network = any(token in lowered for token in ("http://", "https://", "curl", "wget", "fetch"))
        padded = f" {lowered}"
        execute = any(token in padded for token in (" node", " bash", " sh", " powershell")) or "|sh" in lowered
        if network and execute:
            return True
    return False


def _urls_from_base64(content: str) -> list[str]:
    found: list[str] = []
    for match in re.finditer(r"(?:[A-Za-z0-9+/]{4}){8,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", content):
        blob = match.group(0)
        try:
            raw = base64.b64decode(blob, validate=True)
        except Exception:
            continue
        if not raw or len(raw) > 200:
            continue
        try:
            decoded = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        if decoded.startswith(("http://", "https://")) and " " not in decoded:
            if decoded not in found:
                found.append(decoded)
    return found


def _literal_stager_hosts(content: str) -> list[str]:
    lowered = content.lower()
    return [host for host in _STAGER_HOSTS if host in lowered]


def _url_host(url: str) -> str:
    return (urllib.parse.urlparse(url).hostname or "").lower()


def _urls(text: str) -> list[str]:
    found: list[str] = []
    for match in _URL_RE.findall(text or ""):
        cleaned = match.rstrip(").,;]")
        if cleaned not in found:
            found.append(cleaned)
    return found


def _worst(labels: list[str]) -> str:
    order = ("malicious", "suspicious", "unknown", "safe")
    for label in order:
        if label in labels:
            return label
    return "unknown"


def _host(target: str) -> str:
    text = (target or "").strip().lower()
    if "://" in text:
        text = urllib.parse.urlparse(text).hostname or ""
    return text.split("/")[0].split(":")[0]


def _owner_owned(target: str) -> bool:
    """kyuto-prod is authorized because this account owns Apurvashelar/kyuto-prod.

    That acknowledgement never becomes a hostname on the connectivity allowlist.
    """
    text = (target or "").strip().lower().removesuffix(".git").strip("/")
    for prefix in ("https://", "http://"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    if text.startswith("github.com/"):
        text = text[len("github.com/") :]
    text = text.strip("/")
    return text in {"kyuto-prod", _OWNER_REPO}


def _baseline(host: str) -> list[str]:
    """ZAP baseline or nuclei info/low, only for the configured Juice Shop host."""
    explicit = os.environ.get("BLUEDESK_JUICE_SHOP_URL", "").strip()
    if explicit:
        if _host(explicit) != host:
            return ["BLUEDESK_JUICE_SHOP_URL does not match the allowlisted host. Baseline not started."]
        url = explicit
    else:
        url = f"http://{host}"
    zap = shutil.which("zap-baseline.py")
    nuclei = shutil.which("nuclei")
    if zap:
        return [_run_baseline([zap, "-t", url, "-I", "-m", "1"])]
    if nuclei:
        return [
            _run_baseline(
                [
                    nuclei,
                    "-u",
                    url,
                    "-severity",
                    "info,low",
                    "-rate-limit",
                    "5",
                    "-timeout",
                    "5",
                    "-no-interactsh",
                    "-silent",
                ]
            )
        ]
    return ["zap-baseline.py and nuclei are not installed. No baseline result was invented."]


def _run_baseline(argv: list[str]) -> str:
    try:
        completed = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=70,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{argv[0]} did not finish ({exc.__class__.__name__})."
    text = (completed.stdout or completed.stderr or "").strip().replace("\n", " ")
    return f"{argv[0]} exit {completed.returncode}: {text[:400] or 'no output'}"


def _connect(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=3):
            return f"tcp {host}:{port} connected"
    except OSError as exc:
        return f"tcp {host}:{port} closed or unreachable ({exc.__class__.__name__})"


def _virus_total(url: str, key: str) -> str:
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    request = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers={"x-apikey": key, "User-Agent": "bluedesk"},
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            payload = json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return f"VirusTotal Public API has no URL report for {url}. That is not a clean verdict."
        return f"VirusTotal Public API HTTP {exc.code} for {url}."
    except OSError as exc:
        return f"VirusTotal Public API request failed for {url} ({exc.__class__.__name__})."
    stats = (
        payload.get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    return (
        f"VirusTotal Public API last_analysis_stats for {url}: "
        f"malicious={malicious}, suspicious={suspicious}."
    )


def _urlscan(url: str, key: str) -> str:
    query = urllib.parse.urlencode({"q": f'page.url:"{url}"', "size": "1"})
    request = urllib.request.Request(
        f"https://urlscan.io/api/v1/search/?{query}",
        headers={"API-Key": key, "User-Agent": "bluedesk"},
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            payload = json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return f"urlscan.io search HTTP {exc.code} for {url}."
    except OSError as exc:
        return f"urlscan.io search failed for {url} ({exc.__class__.__name__})."
    results = payload.get("results") or []
    if not results:
        return f"urlscan.io search returned no public scan for {url}."
    verdicts = (results[0].get("verdicts") or {}).get("overall") or {}
    score = verdicts.get("score")
    malicious = verdicts.get("malicious")
    return f"urlscan.io existing scan for {url}: malicious={malicious}, score={score}."
