"""Nearest-safe-version selection for npm packages, Renovate style.

The rules follow how Renovate and Dependabot security updates pick a target:

* only stable releases (no prereleases), never a deprecated release;
* exclude every release OSV.dev lists as affected (vulnerable or malicious),
  evaluated locally from one ``/v1/query`` per package (``introduced``,
  ``fixed`` exclusive, ``last_affected`` inclusive, explicit ``versions``);
* prefer the smallest step: patch in the same minor, then minor in the same
  major, then a rollback to the newest clean release in the same major, and a
  major jump only when nothing else is safe (labelled "breaking change risk");
* Renovate's ``minimumReleaseAge``: prefer releases at least 3 days old, so a
  hijacked release published minutes ago is not chosen as the "fix".

Network calls go to registry.npmjs.org and api.osv.dev only, with a timeout,
and fail soft (return None). Pure functions take the fetched documents.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

REGISTRY = "https://registry.npmjs.org"
OSV_QUERY = "https://api.osv.dev/v1/query"
MIN_RELEASE_AGE = timedelta(days=3)
_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse(version: object) -> tuple[int, int, int, str] | None:
    m = _SEMVER.match(str(version or "").strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4) or ""


def _key(version: str) -> tuple:
    """Sort key: prereleases sort before their release (enough for range checks)."""
    p = parse(version)
    if not p:
        return (-1, -1, -1, 0, "")
    return (p[0], p[1], p[2], 0 if p[3] else 1, p[3])


def stable(version: str) -> bool:
    p = parse(version)
    return bool(p) and not p[3]


# ---------------------------------------------------------------- fetchers


def _get_json(url: str, timeout: float, data: bytes | None = None) -> dict | None:
    headers = {"Accept": "application/json", "User-Agent": "bluedesk-patch"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode())
    except (urllib.error.URLError, OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def fetch_packument(name: str, timeout: float = 4.0) -> dict | None:
    """Full npm packument (versions, time, repository), or None."""
    doc = _get_json(f"{REGISTRY}/{quote(name, safe='@')}", timeout)
    return doc if doc and isinstance(doc.get("versions"), dict) else None


def fetch_osv(name: str, timeout: float = 4.0) -> list[dict] | None:
    """Every OSV record for the npm package (one query, no version), or None."""
    body = json.dumps({"package": {"name": name, "ecosystem": "npm"}}).encode()
    doc = _get_json(OSV_QUERY, timeout, body)
    if doc is None:
        return None
    vulns = doc.get("vulns") or []
    return [v for v in vulns if isinstance(v, dict)]


# ---------------------------------------------------------------- OSV evaluation


def _in_events(version: str, events: list[dict]) -> bool:
    """OSV SEMVER/ECOSYSTEM range: introduced inclusive, fixed exclusive, last_affected inclusive."""
    v = _key(version)
    affected = False
    for event in sorted(
        (e for e in events if isinstance(e, dict)),
        key=lambda e: _key(next(iter(e.values()), "0")) if next(iter(e.values()), "0") != "0" else (-1,),
    ):
        if "introduced" in event:
            start = event["introduced"]
            if start == "0" or v >= _key(start):
                affected = True
        elif "fixed" in event:
            if v >= _key(event["fixed"]):
                affected = False
        elif "last_affected" in event:
            if v > _key(event["last_affected"]):
                affected = False
    return affected


def affected_by(version: str, vuln: dict, name: str = "") -> bool:
    for entry in vuln.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package") or {}
        if name and pkg.get("name") and pkg.get("name") != name:
            continue
        if version in (entry.get("versions") or []):
            return True
        for rng in entry.get("ranges") or []:
            if isinstance(rng, dict) and rng.get("type") in {"SEMVER", "ECOSYSTEM"}:
                if _in_events(version, rng.get("events") or []):
                    return True
    return False


def vulns_for(version: str, vulns: list[dict], name: str = "") -> list[str]:
    return [str(v.get("id")) for v in vulns if v.get("id") and affected_by(version, v, name)]


# ---------------------------------------------------------------- selection


def change_type(current: str, target: str) -> str:
    """patch / minor / major / rollback (older release), Renovate's updateType names plus rollback."""
    a, b = parse(current), parse(target)
    if not a or not b:
        return "pin"
    if _key(target) < _key(current):
        return "rollback" if a[0] == b[0] else "major"
    if a[0] != b[0]:
        return "major"
    if a[1] != b[1]:
        return "minor"
    return "patch"


def breaking(current: str, target: str) -> bool:
    """Major jump, or a minor jump inside 0.x (semver treats that as breaking)."""
    a, b = parse(current), parse(target)
    if not a or not b:
        return False
    return a[0] != b[0] or (a[0] == 0 and a[1] != b[1])


def _published(doc: dict, version: str) -> datetime | None:
    raw = (doc.get("time") or {}).get(version)
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None


def safe_versions(doc: dict, vulns: list[dict], name: str = "") -> list[str]:
    out = []
    for version, meta in (doc.get("versions") or {}).items():
        if not stable(version):
            continue
        if isinstance(meta, dict) and meta.get("deprecated"):
            continue
        if vulns_for(version, vulns, name):
            continue
        out.append(version)
    return sorted(out, key=_key)


def select_version(
    current: str, doc: dict, vulns: list[dict], name: str = "", now: datetime | None = None
) -> tuple[str | None, str]:
    """(target, reason). target is None when no published release is safe."""
    cur = parse(current)
    if not cur:
        return None, f"current version {current!r} is not an exact semver"
    candidates = [v for v in safe_versions(doc, vulns, name) if v != current]
    if not candidates:
        return None, "no published stable release is free of known advisories"
    now = now or datetime.now(timezone.utc)
    aged = [v for v in candidates if (_published(doc, v) or now - MIN_RELEASE_AGE) <= now - MIN_RELEASE_AGE]
    pool = aged or candidates
    age_note = "" if aged else " (every safe release is under 3 days old)"
    ck = _key(current)
    same_minor_up = [v for v in pool if parse(v)[:2] == cur[:2] and _key(v) > ck]
    same_major_up = [v for v in pool if parse(v)[0] == cur[0] and _key(v) > ck]
    same_major_down = [v for v in pool if parse(v)[0] == cur[0] and _key(v) < ck]
    higher_major = [v for v in pool if parse(v)[0] > cur[0]]
    if same_minor_up:
        return same_minor_up[0], "nearest patch release with no known advisory" + age_note
    if same_major_up:
        return same_major_up[0], "nearest minor release with no known advisory" + age_note
    if same_major_down:
        return same_major_down[-1], "newest clean release in the same major (no safe newer release yet)" + age_note
    if higher_major:
        return higher_major[0], "only a new major release is safe" + age_note
    lower = [v for v in pool if _key(v) < ck]
    if lower:
        return lower[-1], "only an older major release is safe" + age_note
    return None, "no published stable release is free of known advisories"


# ---------------------------------------------------------------- links


def github_repo(doc: dict | None) -> str:
    """https://github.com/owner/repo from the packument's repository field, or ''."""
    repo = (doc or {}).get("repository")
    url = repo.get("url") if isinstance(repo, dict) else repo
    if not isinstance(url, str):
        return ""
    m = re.search(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#].*)?$", url.strip())
    if not m:
        m = re.match(r"^(?:github:)?([\w.-]+)/([\w.-]+)$", url.strip())
    return f"https://github.com/{m.group(1)}/{m.group(2)}" if m else ""


def compare_url(doc: dict | None, repo: str, old: str, new: str) -> str:
    """GitHub compare between the two releases' gitHead commits, when both are known."""
    if not repo:
        return ""
    versions = (doc or {}).get("versions") or {}
    a = (versions.get(old) or {}).get("gitHead") if isinstance(versions.get(old), dict) else None
    b = (versions.get(new) or {}).get("gitHead") if isinstance(versions.get(new), dict) else None
    if a and b and re.fullmatch(r"[0-9a-f]{7,40}", a) and re.fullmatch(r"[0-9a-f]{7,40}", b):
        return f"{repo}/compare/{a}...{b}"
    return ""
