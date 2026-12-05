"""Remediation planning for known-malicious npm pins.

The shape follows the tools teams already trust for this job:

* Dependabot security updates and Renovate's ``vulnerabilityAlerts`` PRs: one
  table row per package (from, to, advisory links) plus release-style notes.
* OSV-Scanner's ``fix`` mode (guided remediation): patch the manifest and the
  lockfile together so ``npm ci`` installs exactly the pinned tarball.

Pure Python. The only network call is the npm registry lookup in
``registry_dist``, which callers can swap for tests.
"""

from __future__ import annotations

import copy
import difflib
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import quote

from bluedesk.logic import rereview

DEP_BLOCKS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
REGISTRY = "https://registry.npmjs.org"
_EXACT_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


@dataclass(frozen=True)
class RemediationPin:
    name: str
    from_version: str
    to_version: str
    ids: tuple[str, ...]
    source: str = "bluedesk"  # "bluedesk" (local table) or "osv" (Vuln Agent finding)


@dataclass
class RemediationPlan:
    pins: list[RemediationPin]
    patched: dict
    unresolved: list[dict] = field(default_factory=list)  # flagged, but no known fix version

    @property
    def empty(self) -> bool:
        return not self.pins


def is_exact(spec: object) -> bool:
    return isinstance(spec, str) and bool(_EXACT_RE.match(spec.strip()))


def advisory_url(advisory_id: str) -> str:
    if advisory_id.upper().startswith("GHSA-"):
        return f"https://github.com/advisories/{advisory_id}"
    return f"https://osv.dev/vulnerability/{advisory_id}"


def _ids(raw: object) -> tuple[str, ...]:
    out: list[str] = []
    for item in raw or []:
        value = item.get("id") if isinstance(item, dict) else item
        if isinstance(value, str) and value.strip() and value.strip() not in out:
            out.append(value.strip())
    return tuple(out)


def _installed(pkg: dict) -> dict[str, str]:
    found: dict[str, str] = {}
    for block in DEP_BLOCKS:
        deps = pkg.get(block)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if is_exact(spec):
                    found.setdefault(name, spec.strip().lstrip("=v"))
    return found


def plan_remediation(pkg: dict, extra_advisories: list[dict] | None = None) -> RemediationPlan:
    """Every known-malicious exact pin in ``pkg`` and the patched manifest.

    The BlueDesk table (``logic.rereview``, which sees every bad pin, not just
    round 1) wins on conflicts. ``extra_advisories`` are Vuln Agent / OSV rows:
    ``name``, ``exact_version`` or ``from``, ``fix`` or ``to``, ``advisories``.
    A row only counts if the manifest pins that exact version.
    """
    pkg = pkg if isinstance(pkg, dict) else {}
    installed = _installed(pkg)
    pins: dict[str, RemediationPin] = {}
    for found in rereview(pkg).findings:
        pins[found.package] = RemediationPin(
            found.package, found.from_version, found.to_version, tuple(found.advisory_ids)
        )
    unresolved: list[dict] = []
    for row in extra_advisories or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or row.get("package") or "").strip()
        bad = str(row.get("exact_version") or row.get("from") or row.get("version") or "").strip()
        fix = str(row.get("fix") or row.get("to") or row.get("fixed") or "").strip()
        ids = _ids(row.get("advisories") or row.get("ids") or row.get("advisory_ids"))
        if not name or not bad or installed.get(name) != bad:
            continue
        if name in pins:
            local = pins[name]
            merged = local.ids + tuple(i for i in ids if i not in local.ids)
            pins[name] = RemediationPin(local.name, local.from_version, local.to_version, merged, local.source)
            continue
        if not is_exact(fix) or fix == bad:
            unresolved.append({"name": name, "from": bad, "ids": list(ids)})
            continue
        pins[name] = RemediationPin(name, bad, fix, ids, "osv")
    ordered = sorted(pins.values(), key=lambda p: p.name)
    return RemediationPlan(ordered, apply_manifest(pkg, ordered), unresolved)


def apply_manifest(pkg: dict, pins: list[RemediationPin]) -> dict:
    patched = copy.deepcopy(pkg)
    for pin in pins:
        for block in DEP_BLOCKS:
            deps = patched.get(block)
            if isinstance(deps, dict) and name_in(deps, pin):
                deps[pin.name] = pin.to_version
    return patched


def name_in(deps: dict, pin: RemediationPin) -> bool:
    spec = deps.get(pin.name)
    return isinstance(spec, str) and spec.strip().lstrip("=v") == pin.from_version


def registry_dist(name: str, version: str, timeout: float = 10) -> dict | None:
    """``{"tarball", "integrity"}`` for ``name@version`` from the public npm registry, or None."""
    url = f"{REGISTRY}/{quote(name, safe='@')}/{quote(version)}"
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "bluedesk-patch"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode())
    except (urllib.error.URLError, OSError, ValueError):
        return None
    dist = payload.get("dist") if isinstance(payload, dict) else None
    if not isinstance(dist, dict) or not dist.get("tarball") or not dist.get("integrity"):
        return None
    return {"tarball": dist["tarball"], "integrity": dist["integrity"]}


def patch_lockfile(lock: dict, pins: list[RemediationPin], lookup=registry_dist) -> tuple[dict | None, list[str]]:
    """Rewrite ``package-lock.json`` entries for each pin (version, resolved, integrity).

    Covers lockfile v1 (``dependencies``) and v2/v3 (``packages``). Returns
    ``(None, notes)`` if a registry lookup fails: a half-updated lockfile is
    worse than a stale one, because ``npm ci`` refuses a stale one.
    """
    patched = copy.deepcopy(lock)
    notes: list[str] = []
    for pin in pins:
        dist = lookup(pin.name, pin.to_version)
        if not dist:
            return None, [f"npm registry had no dist for {pin.name}@{pin.to_version}; lockfile left unchanged"]
        touched = 0
        packages = patched.get("packages")
        if isinstance(packages, dict):
            root = packages.get("")
            if isinstance(root, dict):
                for block in DEP_BLOCKS:
                    deps = root.get(block)
                    if isinstance(deps, dict) and name_in(deps, pin):
                        deps[pin.name] = pin.to_version
            for key, entry in packages.items():
                if (key == f"node_modules/{pin.name}" or key.endswith(f"/node_modules/{pin.name}")) and isinstance(entry, dict):
                    if entry.get("version") == pin.from_version:
                        entry.update(version=pin.to_version, resolved=dist["tarball"], integrity=dist["integrity"])
                        touched += 1
        legacy = patched.get("dependencies")
        if isinstance(legacy, dict):
            touched += _patch_legacy(legacy, pin, dist)
        notes.append(f"{pin.name}: {touched} lockfile entr{'y' if touched == 1 else 'ies'} -> {pin.to_version}")
    return patched, notes


def _patch_legacy(deps: dict, pin: RemediationPin, dist: dict) -> int:
    touched = 0
    for name, entry in deps.items():
        if not isinstance(entry, dict):
            continue
        if name == pin.name and entry.get("version") == pin.from_version:
            entry.update(version=pin.to_version, resolved=dist["tarball"], integrity=dist["integrity"])
            touched += 1
        nested = entry.get("dependencies")
        if isinstance(nested, dict):
            touched += _patch_legacy(nested, pin, dist)
    return touched


def dump_json(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def unified_diff(path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True), after.splitlines(keepends=True), f"a/{path}", f"b/{path}"
        )
    )


def pr_title(pins: list[RemediationPin]) -> str:
    parts = ", ".join(f"{p.name} {p.from_version} -> {p.to_version}" for p in pins)
    return f"fix(deps): pin {parts} [security]"


def pr_body(
    plan: RemediationPlan, files: list[str], lock_notes: list[str] | None = None, meta: dict | None = None
) -> str:
    """Dependabot/Renovate-style security PR body.

    ``meta`` is the dict from ``bluedesk.skills.patch_plan.plan_remediation``
    (change type, confidence, release links, overrides, labels). Without it the
    body is built from the pins alone.
    """
    from bluedesk.skills.patch_versions import breaking, change_type

    info = {p.get("name"): p for p in (meta or {}).get("pins", []) if isinstance(p, dict)}
    rows, links, malicious = [], [], []
    for pin in plan.pins:
        extra = info.get(pin.name, {})
        adv = ", ".join(f"[{i}]({advisory_url(i)})" for i in pin.ids) or "n/a"
        kind = extra.get("change_type") or change_type(pin.from_version, pin.to_version)
        is_mal = bool(extra.get("malicious")) or pin.source == "bluedesk" or any(i.upper().startswith("MAL-") for i in pin.ids)
        if is_mal:
            malicious.append(pin)
        if extra.get("breaking") or breaking(pin.from_version, pin.to_version):
            kind += " (breaking change risk)"
        confidence = extra.get("confidence") or ("high" if pin.source == "bluedesk" else "medium")
        state = "malicious" if is_mal else "vulnerable"
        rows.append(
            f"| `{pin.name}` | `{pin.from_version}` ({state}) | `{pin.to_version}` | {kind} | {adv} | {confidence} |"
        )
        link = extra.get("compare_url") or extra.get("release_notes_url")
        if link:
            label = "compare" if extra.get("compare_url") else "release notes"
            links.append(f"- `{pin.name}` {pin.to_version}: [{label}]({link})"
                         + (f". {extra['newer_clean']} is also clean; take it later in a normal update." if extra.get("newer_clean") else ""))
    labels = (meta or {}).get("labels") or ["security", "dependencies"]
    lines = [
        "<!-- bluedesk:remediation -->",
        "## BlueDesk security remediation",
        "",
        f"This PR pins {len(plan.pins)} npm package{'s' if len(plan.pins) != 1 else ''} away from "
        "known-malicious or vulnerable releases. "
        "Each fix is an **exact pin to the nearest safe release**, not a range, "
        "so the install is reproducible and the bad tarball cannot be re-resolved.",
        "",
        "| Package | From | To | Change type | Advisory | Confidence |",
        "| --- | --- | --- | --- | --- | --- |",
        *rows,
        "",
        "**Files changed:** " + ", ".join(f"`{f}`" for f in files),
        "**Labels:** " + ", ".join(f"`{l}`" for l in labels),
    ]
    if links:
        lines += ["", "### Release notes", "", *links]
    if malicious:
        names = ", ".join(f"`{p.name}@{p.from_version}`" for p in malicious)
        lines += [
            "",
            "### Why this is urgent",
            "",
            f"{names} {'is a' if len(malicious) == 1 else 'are'} **malicious release{'s' if len(malicious) != 1 else ''}** "
            "(MAL- advisory: the package account was taken over and the tarball carries attacker code), "
            "not an ordinary bug. Code runs at import time on every machine and CI job that installed it, "
            "so the exposure started at install, not at merge. Merge this first, then work the aftercare list.",
        ]
    overrides = (meta or {}).get("overrides") or {}
    if overrides:
        lines += ["", "**npm overrides added** for transitive copies: `" + json.dumps(overrides) + "`"]
    if lock_notes:
        lines += ["", "<details><summary>Lockfile changes</summary>", "", *[f"- {n}" for n in lock_notes], "", "</details>"]
    if plan.unresolved:
        lines += ["", "**Flagged without a known fix (not changed here):** "
                  + ", ".join(f"`{u['name']}@{u['from']}`" for u in plan.unresolved)]
    names = " ".join(p.name for p in plan.pins)
    lines += [
        "",
        "### Aftercare checklist",
        "",
        "- [ ] Do **not** run `npm install` on the old tree. After merge, run `npm cache clean --force` and `npm ci` from a clean cache / fresh CI runner.",
        f"- [ ] Check the lockfile resolves only the fixed versions: `npm ls {names}`.",
        "- [ ] Rotate any npm, GitHub, cloud and crypto-wallet tokens that a machine or CI job with the bad versions installed could read.",
        "- [ ] Search CI logs for installs during the exposure window (from the bad release's publish time until this merge) "
        f"and list every job that resolved {', '.join(f'{p.name}@{p.from_version}' for p in plan.pins)}.",
        "- [ ] Purge dependency caches (CI `~/.npm` cache keys, Docker layer caches, artifact proxies) that may hold the bad tarball.",
        "- [ ] Rebuild and redeploy any artifact or container image built while the bad versions were installed.",
        "- [ ] Add `npm audit signatures` to CI and publish with npm provenance (`npm publish --provenance`) so tampered releases fail the build.",
        "- [ ] Bump past the pin later (e.g. a newer clean release) in a normal dependency update, once this is merged.",
        "",
        "### How this was produced",
        "",
        "Advisory data: BlueDesk Vuln Agent table + [OSV.dev](https://osv.dev). Versions: npm registry, filtered against OSV. "
        "PR shape modeled on Dependabot security updates, Renovate vulnerability alerts and OSV-Scanner guided remediation.",
        "",
        "---",
        "_Generated by BlueDesk Patch Agent; reviewed by Review Agent._",
    ]
    return "\n".join(lines)
