"""Review Agent: re-check the file after a pin. Same advisory table, no second opinion model.

``report`` re-checks a local tree (express/fixture flow). ``review_pr`` reviews a
real GitHub pull request: it reads the PR files and the head/base package.json,
runs the checklist in ``bluedesk.skills.pr_review`` (danger.js / reviewdog style)
and posts the verdict as a COMMENT review, because a token cannot approve its
own pull request.
"""

from __future__ import annotations

from bluedesk import github_pr as gh
from bluedesk.logic import ReviewVerdict, rereview
from bluedesk.skills.pr_review import (
    DIFF_RULE_COUNT,
    TOTAL_CHECKS,
    evaluate,
    render_chat,
    render_findings,
    render_fixes,
    render_markdown,
)

NAME = "Review Agent"


class Review:
    name = NAME

    def review(self, package_json: dict) -> ReviewVerdict:
        return rereview(package_json)

    def report(self, package_json: dict) -> str:
        verdict = self.review(package_json)
        return f"{self.name}: {verdict.summary}"

    def review_pr(self, repo: str, number: int, post: bool = True) -> str:
        """Checklist review of ``repo`` PR ``number``. Returns chat text; never raises."""
        try:
            return self._review_pr(repo, int(number), post)
        except Exception as exc:  # noqa: BLE001 - chat agents must not crash
            text = str(exc)
            token = gh.env_token()
            if token:
                text = text.replace(token, "***")
            return f"{self.name}: could not review {repo}#{number}: {text}"

    def _review_pr(self, repo: str, number: int, post: bool) -> str:
        owner, name = gh.split_repo(repo)
        token = gh.env_token()
        pr = gh._request("GET", f"/repos/{owner}/{name}/pulls/{number}", token)
        head = pr.get("head") or {}
        base = pr.get("base") or {}
        head_sha, base_sha = head.get("sha", ""), base.get("sha", "")
        head_repo = ((head.get("repo") or {}).get("full_name") or f"{owner}/{name}").split("/", 1)
        files = gh._request("GET", f"/repos/{owner}/{name}/pulls/{number}/files?per_page=100", token)
        files = files if isinstance(files, list) else []
        base_pkg, _s, _t = gh.read_json(token, owner, name, "package.json", base_sha or base.get("ref", ""))
        head_pkg, _s, _t = gh.read_json(token, head_repo[0], head_repo[1], "package.json", head_sha)
        head_lock, _s, _t = gh.read_json(token, head_repo[0], head_repo[1], "package-lock.json", head_sha)

        result = evaluate(files, base_pkg, head_pkg, head_lock)
        url = pr.get("html_url") or f"https://github.com/{owner}/{name}/pull/{number}"
        blocking = result.blocking
        failed = [c for c in result.checks if not c.ok]
        if result.verdict == "APPROVE":
            bottom = ("The checklist passed, but the diff rules did not run, so review the code by hand."
                      if result.rules_error else
                      "The change is safe to merge. Every check passed and the diff rules found nothing."
                      if not result.findings else
                      f"The change is safe to merge. Every check passed; {len(result.findings)} lower-severity note(s) below are worth a look.")
        else:
            why = []
            if failed:
                why.append(f"{len(failed)} checklist check(s) failed")
            if blocking:
                why.append(f"{len(blocking)} high or critical finding(s) on added lines")
            bottom = "Do not merge yet: " + " and ".join(why) + "."
        lines = [
            f"**{self.name}: {result.verdict} ({result.passed}/{len(result.checks)} checks passed)** for PR #{number} {url}",
            "",
            bottom,
            "",
            (f"Ran {TOTAL_CHECKS} security checks: {len(result.checks)} checklist checks and {DIFF_RULE_COUNT} diff rules "
             f"over {result.added_lines} added lines. {len(result.findings)} finding(s), {len(blocking)} high or critical.")
            if not result.rules_error
            else f"Ran {len(result.checks)} checklist checks. The {DIFF_RULE_COUNT} diff rules did not run (internal error).",
            "",
            "**Checks**",
            render_chat(result),
        ]
        if result.findings:
            lines += ["", "**What we found**", render_findings(result.findings, 8)]
            lines += ["", "**What to fix**" if blocking else "**What to do now**", render_fixes(result.findings, 4)]
            if len(result.findings) > 8:
                rest = result.findings[8:]
                lines += ["", "**Details**", f"{len(rest)} more: " + ", ".join(f"{f.rule_id} {f.where}" for f in rest[:20])
                          + (" and more, see the GitHub review." if len(rest) > 20 else ".")]
        if post:
            if not token:
                lines.append("Not posted: GITHUB_TOKEN is not set.")
            else:
                try:
                    posted = gh._request(
                        "POST",
                        f"/repos/{owner}/{name}/pulls/{number}/reviews",
                        token,
                        {"body": render_markdown(result, head_sha), "event": "COMMENT", "commit_id": head_sha}
                        if head_sha
                        else {"body": render_markdown(result, head_sha), "event": "COMMENT"},
                    )
                    lines.append(f"Posted review: {posted.get('html_url') or url}")
                except gh.GitHubError as exc:
                    lines.append(f"Verdict not posted: {str(exc).replace(token, '***')}")
        return "\n".join(lines)
