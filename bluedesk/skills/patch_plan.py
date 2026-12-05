"""Patch Agent remediation plan: the whole fix, without opening a pull request.

``plan_remediation(packages, online=True)`` takes the Vuln Agent's flagged
package rows (``name``, ``exact_version``/``from``, ``advisories``, ``fix``,
``field``) and returns a dict with the chosen pins, unresolved packages,
lockfile work, npm ``overrides`` for transitive copies, commands, labels and a
ready-to-send chat reply in ``text``. It never writes to GitHub.

Target versions: the BlueDesk known-good table wins (chalk 5.6.1 -> 5.6.0,
debug 4.4.2 -> 4.4.1, the last clean releases before the September 2025 npm
hijack). Everything else goes through ``patch_versions.select_version``
(npm registry + OSV.dev). Offline, an exact version from the finding's fix
text is used as is, with low confidence.
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor, wait

from bluedesk.logic import rereview
from bluedesk.skills import patch_versions as pv
from bluedesk.skills.remediation import advisory_url

BREAKING_LABEL = "breaking change risk"
_FIX_RE = re.compile(r"^\s*(?:pin|upgrade to|update to|bump to|use)?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\s*$", re.I)
DEV_BLOCKS = {"devDependencies"}


def fix_version(fix: object) -> str:
    """'pin 4.4.1' / '4.4.1' / 'v4.4.1' -> '4.4.1'; anything else -> ''."""
    m = _FIX_RE.match(str(fix or ""))
    return m.group(1) if m else ""


def _ids(raw: object) -> list[str]:
    out: list[str] = []
    for item in raw or []:
        value = item.get("id") if isinstance(item, dict) else item
        if isinstance(value, str) and value.strip() and value.strip() not in out:
            out.append(value.strip())
    return out


def _known_good(name: str, version: str) -> tuple[str, list[str]] | None:
    found = rereview({"dependencies": {name: version}}).findings
    return (found[0].to_version, list(found[0].advisory_ids)) if found else None


# ---------------------------------------------------------------- lockfile


def lock_occurrences(lock: dict | None, name: str, version: str) -> list[str]:
    """Lockfile paths that resolve ``name`` at ``version`` (v1 nested and v2/v3 packages)."""
    if not isinstance(lock, dict):
        return []
    out: list[str] = []
    packages = lock.get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            if (key == f"node_modules/{name}" or key.endswith(f"/node_modules/{name}")) and isinstance(entry, dict):
                if entry.get("version") == version:
                    out.append(key)

    def walk(deps: object, prefix: str) -> None:
        if not isinstance(deps, dict):
            return
        for dep, entry in deps.items():
            if not isinstance(entry, dict):
                continue
            path = f"{prefix}node_modules/{dep}"
            if dep == name and entry.get("version") == version and path not in out:
                out.append(path)
            walk(entry.get("dependencies"), path + "/")

    walk(lock.get("dependencies"), "")
    return out


def _direct(manifest: dict | None, lock: dict | None) -> set[str]:
    names: set[str] = set()
    for source in (manifest, ((lock or {}).get("packages") or {}).get("") if isinstance(lock, dict) else None):
        if isinstance(source, dict):
            for block in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                if isinstance(source.get(block), dict):
                    names.update(source[block])
    return names


def overrides_for(pins: list[dict], lock: dict | None, manifest: dict | None) -> dict[str, str]:
    """npm ``overrides`` for pins that also appear as transitive copies in the lockfile.

    A direct dependency gets ``"$name"`` (npm's reference to the direct spec) so
    the override can never conflict with it (npm EOVERRIDE).
    """
    direct = _direct(manifest, lock)
    out: dict[str, str] = {}
    for pin in pins:
        paths = lock_occurrences(lock, pin["name"], pin["from"])
        nested = [p for p in paths if p.count("node_modules/") > 1 or pin["name"] not in direct]
        if nested:
            out[pin["name"]] = f"${pin['name']}" if pin["name"] in direct else pin["to"]
    return out


# ---------------------------------------------------------------- planning


def _lookup(names: list[str], online: bool, budget_s: float, fetch_packument, fetch_osv) -> dict[str, tuple]:
    """name -> (packument|None, vulns|None), fetched in parallel inside ``budget_s``."""
    if not online or not names:
        return {n: (None, None) for n in names}
    deadline = time.monotonic() + budget_s
    per_call = max(1.0, min(4.0, budget_s / 2))
    pool = ThreadPoolExecutor(max_workers=min(8, 2 * len(names)))
    futures = {}
    for n in names:
        futures[(n, "doc")] = pool.submit(fetch_packument, n, per_call)
        futures[(n, "osv")] = pool.submit(fetch_osv, n, per_call)
    wait(list(futures.values()), timeout=max(0.1, deadline - time.monotonic()))
    pool.shutdown(wait=False, cancel_futures=True)

    def result(key):
        fut = futures[key]
        if not fut.done():
            return None
        try:
            return fut.result()
        except Exception:  # noqa: BLE001 - fail soft
            return None

    return {n: (result((n, "doc")), result((n, "osv"))) for n in names}


def plan_remediation(
    packages: list[dict],
    online: bool = True,
    *,
    lock: dict | None = None,
    manifest: dict | None = None,
    budget_s: float = 8.0,
    fetch_packument=None,
    fetch_osv=None,
    now=None,
    slug: str = "",
) -> dict:
    """Plan every fix for the flagged ``packages``. Pure apart from read-only registry/OSV lookups."""
    rows = []
    for row in packages or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or row.get("package") or "").strip()
        current = str(row.get("exact_version") or row.get("from") or row.get("version") or "").strip().lstrip("=v")
        ids = _ids(row.get("advisories") or row.get("ids") or row.get("advisory_ids"))
        if name and current and (ids or _known_good(name, current)) and (name, current) not in {r[:2] for r in rows}:
            rows.append((name, current, ids, row))
    lookups = _lookup(sorted({r[0] for r in rows}), online, budget_s,
                      fetch_packument or pv.fetch_packument, fetch_osv or pv.fetch_osv)

    pins: list[dict] = []
    unresolved: list[dict] = []
    for name, current, ids, row in rows:
        field = str(row.get("field") or "dependencies")
        doc, vulns = lookups.get(name, (None, None))
        repo = pv.github_repo(doc)
        known = _known_good(name, current)
        if known:
            ids = known[1] + [i for i in ids if i not in known[1]]
        malicious = bool(row.get("malicious")) or any(i.upper().startswith("MAL-") for i in ids) or bool(known)
        base = {"name": name, "from": current, "field": field, "malicious": malicious,
                "advisories": [{"id": i, "url": advisory_url(i)} for i in ids], "repo_url": repo,
                "release_notes_url": f"{repo}/releases" if repo else ""}
        target, reason, source, confidence, newer = "", "", "", "", ""
        if known:
            target, source = known[0], "BlueDesk known-good pin"
            reason = "last clean release before the hijacked one"
            confidence = "high"
            if vulns is not None and pv.vulns_for(target, vulns, name):
                confidence, reason = "medium", reason + "; OSV now lists an advisory for it too, review"
            elif vulns is not None:
                reason += "; OSV confirms no advisory for it"
            if doc is not None and vulns is not None:
                best, _why = pv.select_version(current, doc, vulns, name, now)
                if best and best != target and pv._key(best) > pv._key(target):
                    newer = best
        elif doc is not None and vulns is not None:
            best, why = pv.select_version(current, doc, vulns, name, now)
            if not best:
                unresolved.append(dict(base, reason=why + (
                    ". It is a devDependency, so it is not shipped to production." if field in DEV_BLOCKS else "")))
                continue
            target, reason, source = best, why, "npm registry + OSV.dev"
            kind = pv.change_type(current, target)
            confidence = "high" if kind in {"patch", "rollback"} else ("medium" if kind == "minor" else "low")
        else:
            target = fix_version(row.get("fix") or row.get("to") or row.get("fixed"))
            if not target or target == current:
                unresolved.append(dict(base, reason="npm registry or OSV.dev did not answer, and the finding names no exact fixed version"
                                       if online else "offline, and the finding names no exact fixed version"))
                continue
            source, confidence = "Vuln Agent finding", "low"
            reason = "fixed version named by the advisory; not re-verified (registry or OSV unavailable)" if online else \
                "fixed version named by the advisory; not re-verified (offline)"
        kind = pv.change_type(current, target)
        pins.append(dict(base, to=target, change_type=kind, breaking=pv.breaking(current, target),
                         confidence=confidence, source=source, reason=reason, newer_clean=newer,
                         compare_url=pv.compare_url(doc, repo, current, target)))

    pins.sort(key=lambda p: p["name"])
    labels = ["security", "dependencies"] + ([BREAKING_LABEL] if any(p["breaking"] for p in pins) else [])
    overrides = overrides_for(pins, lock, manifest)
    lock_entries = {p["name"]: lock_occurrences(lock, p["name"], p["from"]) for p in pins} if lock else {}
    commands = []
    prod = [f"{p['name']}@{p['to']}" for p in pins if p["field"] not in DEV_BLOCKS]
    dev = [f"{p['name']}@{p['to']}" for p in pins if p["field"] in DEV_BLOCKS]
    if prod:
        commands.append("npm install " + " ".join(prod) + " --save-exact")
    if dev:
        commands.append("npm install " + " ".join(dev) + " --save-exact --save-dev")
    plan_installs = len(commands)
    if pins:
        commands += ["npm ci", "npm ls " + " ".join(p["name"] for p in pins), "npm audit signatures"]
    plan = {
        "slug": slug,
        "online": online,
        "pins": pins,
        "unresolved": sorted(unresolved, key=lambda u: u["name"]),
        "labels": labels,
        "breaking": BREAKING_LABEL in labels,
        "malicious": any(p["malicious"] for p in pins),
        "overrides": overrides,
        "lockfile": {"present": lock is not None, "entries": lock_entries},
        "commands": commands,
        "install_commands": commands[:plan_installs],
    }
    plan["text"] = format_plan(plan)
    return plan


# ---------------------------------------------------------------- rendering


def _adv(p: dict, limit: int = 2) -> str:
    return ", ".join(f"[{a['id']}]({a['url']})" for a in p["advisories"][:limit]) or "n/a"


def _sentence(text: str) -> str:
    text = (text or "").strip()
    text = text[:1].upper() + text[1:]
    return text if text.endswith(".") else text + "."


def format_plan(plan: dict) -> str:
    """Chat reply: what we found, what to do now, details. Under about 3,500 characters."""
    slug = plan.get("slug") or ""
    where = f" for `{slug}`" if slug else ""
    pins, unresolved = plan.get("pins") or [], plan.get("unresolved") or []
    if not pins and not unresolved:
        return f"**Patch Agent: no fix needed**{where}. No flagged dependency needs a new version."
    lines = [f"**Patch Agent: remediation plan**{where}. No pull request was opened; this is the full fix to apply.", ""]
    lines.append("**What we found**")
    for p in pins:
        tag = "malicious release" if p["malicious"] else "vulnerable release"
        step = f"{p['change_type']}, breaking change risk" if p["breaking"] else p["change_type"]
        lines.append(f"- `{p['name']}` {p['from']} is a {tag} ({_adv(p)}). Pin {p['to']} ({step}, confidence {p['confidence']}).")
    for u in unresolved:
        lines.append(f"- `{u['name']}` {u['from']} ({_adv(u)}): no safe version to pin. {_sentence(u['reason'])}")
    lines += ["", "**What to do now**"]
    steps = []
    if pins:
        steps.append("Run `" + " && ".join(plan["install_commands"]) + "`, then commit package.json and package-lock.json.")
        steps.append("Install from the lockfile only: `npm ci`. Check with `npm ls " + " ".join(p["name"] for p in pins) + "`.")
    if plan.get("overrides"):
        import json as _json

        steps.append("Add to package.json so transitive copies follow: `\"overrides\": "
                     + _json.dumps(plan["overrides"]) + "`.")
    if plan.get("malicious"):
        steps.append("Treat any machine or CI job that installed the bad version as compromised: rotate npm, GitHub and cloud tokens it could read.")
    for u in unresolved:
        steps.append(f"`{u['name']}`: watch {u['advisories'][0]['url'] if u['advisories'] else 'the advisory'} for a fixed release; "
                     "until then limit where it runs.")
    lines += [f"{i}. {s}" for i, s in enumerate(steps, 1)]
    lines += ["", "**Details**"]
    if pins:
        lines.append("| Package | From | To | Change | Advisory | Confidence |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for p in pins:
            lines.append(f"| `{p['name']}` | {p['from']} | {p['to']} | {p['change_type']} | {_adv(p, 1)} | {p['confidence']} |")
        for p in pins:
            extra = [p["reason"], f"source: {p['source']}"]
            if p.get("newer_clean"):
                extra.append(f"{p['newer_clean']} is also clean; bump to it later in a normal update")
            link = p.get("compare_url") or p.get("release_notes_url")
            if link:
                extra.append(f"changes: {link}")
            lines.append(f"- `{p['name']}`: " + "; ".join(extra) + ".")
    lock = plan.get("lockfile") or {}
    if lock.get("present"):
        entries = [f"{n}: {', '.join(paths) or 'not in lockfile'}" for n, paths in lock.get("entries", {}).items()]
        lines.append("- Lockfile entries to regenerate: " + ("; ".join(entries) or "none") + ".")
    elif pins:
        lines.append("- No package-lock.json is committed. Commit the one `npm install` writes, so `npm ci` installs exactly these pins.")
    lines.append("- Labels: " + ", ".join(plan.get("labels") or []) + ".")
    if not plan.get("online"):
        lines.append("- Planned offline: versions were not re-checked against the npm registry or OSV.dev.")
    text = "\n".join(lines)
    return text if len(text) <= 3500 else text[:3450].rsplit("\n", 1)[0] + "\n- (more in the PR body)"
