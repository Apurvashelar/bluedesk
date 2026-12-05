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
        self, repo: str, base: str = "", findings: list[dict] | None = None
    ) -> PatchResult:
        """Open (or refresh) the security PR for ``repo``. Never raises."""
        branch = gh.REMEDIATION_BRANCH
        try:
            return self._remediate(repo, base, findings, branch)
        except Exception as exc:  # noqa: BLE001 - chat agents must not crash
            text = _scrub(str(exc))
            return PatchResult(False, branch=branch, message=f"{self.name}: could not open the PR on {repo}: {text}")

    def _remediate(self, repo: str, base: str, findings: list[dict] | None, branch: str) -> PatchResult:
        owner, name = gh.split_repo(repo)
        full = f"{owner}/{name}"
        token = gh.env_token()

        if not base:
            meta = gh._request("GET", f"/repos/{owner}/{name}", token)
            base = meta.get("default_branch") or "main"
        pkg, _pkg_sha, pkg_text = gh.read_json(token, owner, name, "package.json", base)
        if pkg is None:
            return PatchResult(False, branch=branch, message=f"{self.name}: {full}@{base} has no package.json, nothing to pin.")
        plan = plan_remediation(pkg, findings)
        if plan.empty:
            msg = f"{self.name}: `{full}@{base}` has no known-malicious npm pins, so no PR needed."
            if token:
                existing = gh.open_pull_for(token, owner, name, branch)
                if existing:
                    msg += f" Open BlueDesk PR: {existing.get('html_url')}"
            return PatchResult(True, branch=branch, message=msg)

        new_pkg_text = dump_json(plan.patched)
        lock, _lock_sha, lock_text = gh.read_json(token, owner, name, LOCKFILE, base)
        new_lock_text, lock_notes = None, []
        if lock is not None:
            new_lock, lock_notes = patch_lockfile(lock, plan.pins, lookup=registry_dist)
            if new_lock is not None:
                new_lock_text = dump_json(new_lock)
        files = ["package.json"] + ([LOCKFILE] if new_lock_text else [])
        diff = unified_diff("package.json", pkg_text or "", new_pkg_text)
        if new_lock_text:
            diff += unified_diff(LOCKFILE, lock_text or "", new_lock_text)
        pins = [
            {"name": p.name, "from": p.from_version, "to": p.to_version, "ids": list(p.ids)} for p in plan.pins
        ]
        summary = _pin_summary(plan)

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
        body = pr_body(plan, files, lock_notes)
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
