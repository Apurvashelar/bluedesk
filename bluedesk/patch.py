"""Patch Agent: open the pin pull request. Versions come from Vuln Agent, not from this class.

``open_pr`` is the original two-commit express/fixture flow. ``open_remediation_pr``
is the full-audit flow: one security PR that pins every known-malicious npm
release in package.json (and package-lock.json when present, with the real
npm ``resolved``/``integrity``). The PR body is modeled on Dependabot security
updates and Renovate vulnerability-alert PRs; the manifest+lockfile patch on
OSV-Scanner's guided remediation (``osv-scanner fix``).

Re-runs reuse one branch, ``bluedesk/npm-remediation``:

* open PR on that branch -> bring its files up to date (only if they drifted),
  refresh the PR title/body, report the same URL;
* branch left over without an open PR (closed/merged) -> force-reset it to the
  base head, re-commit, open a fresh PR;
* no branch -> create it, commit, open the PR.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from bluedesk import github_pr as gh
from bluedesk.github_pr import GitHubConfigError, GitHubError, open_pin_pr
from bluedesk.skills import patch_plan
from bluedesk.skills.remediation import (
    RemediationPlan,
    advisory_url,
    dump_json,
    patch_lockfile,
    plan_remediation,
    pr_body,
    pr_title,
    registry_dist,
    unified_diff,
)

NAME = "Patch Agent"
LOCKFILE = "package-lock.json"


@dataclass
class PatchResult:
    ok: bool
    url: str = ""
    number: int = 0
    branch: str = ""
    message: str = ""
    diff: str = ""
    pins: list[dict] = field(default_factory=list)


class Patch:
    name = NAME

    def open_pr(
        self,
        package_json: dict,
        *,
        repo: str | None = None,
        base: str | None = None,
        branch: str | None = None,
    ) -> str:
        try:
            url = open_pin_pr(package_json, repo=repo, base=base, branch=branch)
        except GitHubConfigError as exc:
            return f"{self.name}: {exc}"
        except GitHubError as exc:
            return f"{self.name}: {exc}"
        return f"{self.name}: opened the pin PR: {url}"

    def open_remediation_pr(
        self, repo: str, base: str = "", findings: list[dict] | None = None, *, dry_run: bool = False
    ) -> PatchResult:
        """Open (or refresh) the security PR for ``repo``. Never raises.

        ``dry_run=True`` reads the repository and returns the full remediation
        plan (``message``) and diff without any write to GitHub.
        """
        branch = gh.REMEDIATION_BRANCH
        try:
            return self._remediate(repo, base, findings, branch, dry_run)
        except Exception as exc:  # noqa: BLE001 - chat agents must not crash
            text = _scrub(str(exc))
            return PatchResult(False, branch=branch, message=f"{self.name}: could not open the PR on {repo}: {text}")

    def plan(self, repo: str, findings: list[dict] | None = None, base: str = "") -> PatchResult:
        """Read-only: the remediation plan for ``repo`` as a chat reply. Never writes to GitHub."""
        return self.open_remediation_pr(repo, base, findings, dry_run=True)

    def _remediate(
        self, repo: str, base: str, findings: list[dict] | None, branch: str, dry_run: bool = False
    ) -> PatchResult:
        owner, name = gh.split_repo(repo)
        full = f"{owner}/{name}"
        token = gh.env_token()

        if not base:
            meta = gh._request("GET", f"/repos/{owner}/{name}", token)
            base = meta.get("default_branch") or "main"
        pkg, _pkg_sha, pkg_text = gh.read_json(token, owner, name, "package.json", base)
        if pkg is None:
            return PatchResult(False, branch=branch, message=f"{self.name}: {full}@{base} has no package.json, nothing to pin.")
        meta = _plan_meta(pkg, findings, full)
        plan = plan_remediation(pkg, _with_selected_fixes(findings, meta))
        if plan.empty and dry_run and meta["unresolved"]:
            return PatchResult(True, branch=branch, message=meta["text"])
        if plan.empty:
            msg = f"{self.name}: `{full}@{base}` has no known-malicious npm pins, so no PR needed."
            if token:
                existing = gh.open_pull_for(token, owner, name, branch)
                if existing:
                    msg += f" Open BlueDesk PR: {existing.get('html_url')}"
            return PatchResult(True, branch=branch, message=msg)

        lock, _lock_sha, lock_text = gh.read_json(token, owner, name, LOCKFILE, base)
        meta = _attach_lock(meta, plan, pkg, lock)
        new_pkg_text = dump_json(plan.patched)
        new_lock_text, lock_notes = None, []
        if lock is not None:
            new_lock, lock_notes = patch_lockfile(lock, plan.pins, lookup=registry_dist)
            if new_lock is not None:
                new_lock_text = dump_json(new_lock)
        files = ["package.json"] + ([LOCKFILE] if new_lock_text else [])
        diff = unified_diff("package.json", pkg_text or "", new_pkg_text)
        if new_lock_text:
            diff += unified_diff(LOCKFILE, lock_text or "", new_lock_text)
        info = {p["name"]: p for p in meta["pins"]}
        pins = [
            {"name": p.name, "from": p.from_version, "to": p.to_version, "ids": list(p.ids),
             "change_type": info.get(p.name, {}).get("change_type", ""),
             "confidence": info.get(p.name, {}).get("confidence", "")}
            for p in plan.pins
        ]
        summary = _pin_summary(plan)

        if dry_run:
            text = meta["text"]
            existing = gh.open_pull_for(token, owner, name, branch) if token else None
            if existing:
                text += f"\n- Open BlueDesk PR with this fix: {existing.get('html_url')}"
            return PatchResult(True, str((existing or {}).get("html_url") or ""), int((existing or {}).get("number") or 0),
                               branch, text, diff, pins)

        if not token:
            return PatchResult(
                False,
                branch=branch,
                diff=diff,
                pins=pins,
                message=(
                    f"{self.name}: no PR was opened on `{full}`, because GITHUB_TOKEN is not set. "
                    f"The fix pins {summary}. Apply this diff by hand:\n```diff\n{diff}```"
                ),
            )

        title = pr_title(plan.pins)
        body = pr_body(plan, files, lock_notes, meta)
        existing = gh.open_pull_for(token, owner, name, branch)
        if existing is None:
            base_head = gh.branch_sha(token, owner, name, base)
            if not base_head:
                raise GitHubError(f"base branch {base} not found")
            stale = gh.branch_sha(token, owner, name, branch) is not None
            gh.create_or_reset_branch(token, owner, name, branch, base_head, stale)

        changed = self._sync(token, owner, name, branch, plan, new_pkg_text, new_lock_text)

        if existing is not None:
            number = existing.get("number")
            gh._request("PATCH", f"/repos/{owner}/{name}/pulls/{number}", token, {"title": title, "body": body})
            url = existing.get("html_url", "")
            note = "updated the branch" if changed else "branch already up to date"
            return PatchResult(
                True, url, int(number or 0), branch, f"{self.name}: PR already open: {url} ({note}; pins {summary}).", diff, pins
            )
        try:
            pull = gh._request(
                "POST",
                f"/repos/{owner}/{name}/pulls",
                token,
                {"title": title, "head": branch, "base": base, "body": body, "maintainer_can_modify": True},
            )
        except GitHubError as exc:
            if "-> 422" in str(exc):
                again = gh.open_pull_for(token, owner, name, branch)
                if again:
                    url = again.get("html_url", "")
                    return PatchResult(
                        True, url, int(again.get("number") or 0), branch, f"{self.name}: PR already open: {url}", diff, pins
                    )
            raise
        url = pull.get("html_url", "")
        number = int(pull.get("number") or 0)
        if meta.get("breaking") and number:
            try:
                gh._request("POST", f"/repos/{owner}/{name}/issues/{number}/labels", token,
                            {"labels": [patch_plan.BREAKING_LABEL]})
            except Exception:  # noqa: BLE001 - a missing label never fails the PR
                pass
        return PatchResult(
            True,
            url,
            number,
            branch,
            f"{self.name}: opened PR #{number} on `{full}`: {url}\n\n"
            f"The PR pins {summary}. It changes {', '.join(f'`{f}`' for f in files)}. Review Agent checks it next.",
            diff,
            pins,
        )

    def _sync(self, token, owner, name, branch, plan: RemediationPlan, pkg_text: str, lock_text: str | None) -> bool:
        """Write the desired files onto the branch; skip any that already match."""
        changed = False
        subject = pr_title(plan.pins)
        targets = [("package.json", pkg_text, subject)]
        if lock_text:
            targets.append((LOCKFILE, lock_text, f"{subject} (lockfile)"))
        for path, text, message in targets:
            current, sha = gh.read_file(token, owner, name, path, branch)
            if current is not None and _same_json(current, text):
                continue
            gh.put_file(token, owner, name, path, text, message, branch, sha)
            changed = True
        return changed


def _plan_meta(pkg: dict, findings: list[dict] | None, slug: str) -> dict:
    """Renovate-style plan (versions, links, confidence) for every flagged pin. Read-only, fail soft."""
    rows, seen = [], set()
    known = [{"name": p.name, "exact_version": p.from_version, "advisories": list(p.ids), "malicious": True}
             for p in plan_remediation(pkg).pins]
    installed = _exact_installed(pkg)
    for row in known + [r for r in findings or [] if isinstance(r, dict)]:
        name = str(row.get("name") or row.get("package") or "")
        version = str(row.get("exact_version") or row.get("from") or row.get("version") or "")
        if not name or (name, version) in seen or installed.get(name, {}).get("version") != version:
            continue
        seen.add((name, version))
        rows.append(dict(row, field=row.get("field") or installed[name]["field"]))
    try:
        return patch_plan.plan_remediation(rows, online=True, manifest=pkg, budget_s=6.0, slug=slug)
    except Exception:  # noqa: BLE001 - the planner only enriches; never block the fix on it
        return patch_plan.plan_remediation(rows, online=False, manifest=pkg, slug=slug)


def _exact_installed(pkg: dict) -> dict[str, dict]:
    from bluedesk.skills.remediation import DEP_BLOCKS, is_exact

    out: dict[str, dict] = {}
    for block in DEP_BLOCKS:
        deps = pkg.get(block) if isinstance(pkg, dict) else None
        if isinstance(deps, dict):
            for dep, spec in deps.items():
                if is_exact(spec) and dep not in out:
                    out[dep] = {"version": spec.strip().lstrip("=v"), "field": block}
    return out


def _with_selected_fixes(findings: list[dict] | None, meta: dict) -> list[dict]:
    """Findings with ``fix`` set to the planner's chosen exact version (the local table still wins)."""
    chosen = {(p["name"], p["from"]): p for p in meta.get("pins", [])}
    out = []
    for row in findings or []:
        if not isinstance(row, dict):
            continue
        key = (str(row.get("name") or row.get("package") or ""),
               str(row.get("exact_version") or row.get("from") or row.get("version") or ""))
        pick = chosen.get(key)
        out.append(dict(row, fix=pick["to"]) if pick else row)
    return out


def _attach_lock(meta: dict, plan: RemediationPlan, pkg: dict, lock: dict | None) -> dict:
    """Add lockfile entries and npm overrides (transitive copies only) for the final pins."""
    final = {p.name: p for p in plan.pins}
    pins = [dict(p, to=final[p["name"]].to_version) for p in meta.get("pins", []) if p["name"] in final]
    overrides = patch_plan.overrides_for(pins, lock, pkg) if lock is not None else {}
    if overrides:
        current = plan.patched.get("overrides")
        merged = dict(current) if isinstance(current, dict) else {}
        for key, value in overrides.items():
            merged.setdefault(key, value)
        plan.patched["overrides"] = merged
    meta = dict(meta, overrides=overrides,
                lockfile={"present": lock is not None,
                          "entries": {p["name"]: patch_plan.lock_occurrences(lock, p["name"], p["from"]) for p in pins}
                          if lock is not None else {}})
    meta["text"] = patch_plan.format_plan(meta)
    return meta


def _same_json(a: str, b: str) -> bool:
    try:
        return json.loads(a) == json.loads(b)
    except ValueError:
        return a == b


def _pin_summary(plan: RemediationPlan) -> str:
    return "; ".join(
        f"{p.name} {p.from_version} -> {p.to_version} ({', '.join(p.ids) or 'no id'})" for p in plan.pins
    )


def _scrub(text: str) -> str:
    token = gh.env_token()
    return text.replace(token, "***") if token else text


__all__ = ["Patch", "PatchResult", "advisory_url"]
