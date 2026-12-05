"""Patch Agent's GitHub REST calls. Token comes from the environment.

The default repo is the owner-owned Apurvashelar/kyuto-prod. GITHUB_REPO overrides it.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request
from urllib.parse import quote

from bluedesk.logic import plan_commits

API = "https://api.github.com"
BRANCH = "bluedesk/pin"
DEFAULT_REPO = "Apurvashelar/kyuto-prod"
DEFAULT_EXPRESS_REPO = "Apurvashelar/express"
EXPRESS_BRANCH = "bluedesk/pin-debug"
EXPRESS_BASE = "master"


class GitHubConfigError(RuntimeError):
    pass


class GitHubError(RuntimeError):
    pass


def _normalize_repo(repo: str) -> str:
    repo = repo.strip().removesuffix(".git")
    if repo.startswith("https://github.com/"):
        repo = repo.removeprefix("https://github.com/")
    return repo


def express_repo() -> str:
    raw = os.environ.get("EXPRESS_REPO")
    return _normalize_repo(DEFAULT_EXPRESS_REPO if raw is None else raw)


def config(repo: str | None = None) -> tuple[str, str, str]:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if repo is None:
        raw = os.environ.get("GITHUB_REPO")
        repo = DEFAULT_REPO if raw is None else raw
    repo = _normalize_repo(repo)
    if not token or repo.count("/") != 1:
        raise GitHubConfigError(
            "Set GITHUB_TOKEN and GITHUB_REPO=OWNER/REPO. "
            f"Default repo is {DEFAULT_REPO}."
        )
    owner, name = repo.split("/", 1)
    return token, owner, name


def open_pin_pr(
    package_json: dict | None = None,
    *,
    repo: str | None = None,
    base: str | None = None,
    branch: str | None = None,
) -> str:
    """Read package.json from the target repo, pin it, and open the pull request."""
    token, owner, name = config(repo)
    branch = branch or BRANCH
    if not base:
        meta = _request("GET", f"/repos/{owner}/{name}", token)
        base = meta["default_branch"]
    ref = _request("GET", f"/repos/{owner}/{name}/git/ref/heads/{base}", token)
    base_sha = ref["object"]["sha"]
    remote, file_sha = _read_package(token, owner, name, base)
    source = remote if remote is not None else package_json
    if source is None:
        raise GitHubError("package.json is missing and no local file was passed.")
    commits = plan_commits(source)
    if not commits:
        raise GitHubError("Nothing to pin.")
    _ensure_branch(token, owner, name, base_sha, branch)
    body = (
        "Patch Agent opened this from Vuln Agent's pins. Review Agent re-checked before the second commit.\n\n"
        + "\n".join(f"- {message}" for message, _ in commits)
        + "\n\nDo not npm install this tree. Clear the npm cache from a clean machine "
        "and rotate tokens the bad release could have read."
    )
    try:
        for message, tree in commits:
            file_sha = _put_package(token, owner, name, message, tree, file_sha, branch)
        pull = _request(
            "POST",
            f"/repos/{owner}/{name}/pulls",
            token,
            {
                "title": _pr_title(commits),
                "head": branch,
                "base": base,
                "body": body,
            },
        )
    except GitHubError as exc:
        if _conflict(exc):
            url = _existing_pr_url(token, owner, name, branch)
            if url:
                return f"PR already open: {url}"
        raise
    return pull["html_url"]


def _pr_title(commits: list[tuple[str, dict]]) -> str:
    return "; ".join(message.split(" (", 1)[0] for message, _tree in commits)


def _conflict(exc: GitHubError) -> bool:
    text = str(exc)
    return "-> 409" in text or "-> 422" in text


def _existing_pr_url(token: str, owner: str, name: str, branch: str) -> str | None:
    try:
        head = quote(f"{owner}:{branch}", safe="")
        pulls = _request(
            "GET",
            f"/repos/{owner}/{name}/pulls?head={head}&state=open",
            token,
        )
    except GitHubError:
        return None
    if not isinstance(pulls, list) or not pulls:
        return None
    return pulls[0].get("html_url") or None


def _ensure_branch(token: str, owner: str, name: str, sha: str, branch: str) -> None:
    try:
        _request(
            "POST",
            f"/repos/{owner}/{name}/git/refs",
            token,
            {"ref": f"refs/heads/{branch}", "sha": sha},
        )
    except GitHubError as exc:
        if "422" not in str(exc):
            raise


def _read_package(token: str, owner: str, name: str, ref: str) -> tuple[dict | None, str | None]:
    try:
        payload = _request(
            "GET",
            f"/repos/{owner}/{name}/contents/package.json?ref={ref}",
            token,
        )
    except GitHubError as exc:
        if "404" in str(exc):
            return None, None
        raise
    raw = base64.b64decode(payload["content"]).decode()
    return json.loads(raw), payload["sha"]


def _put_package(
    token: str, owner: str, name: str, message: str, tree: dict, file_sha: str | None, branch: str
) -> str:
    encoded = base64.b64encode((json.dumps(tree, indent=2) + "\n").encode()).decode()
    body: dict[str, str] = {
        "message": message,
        "content": encoded,
        "branch": branch,
    }
    if file_sha:
        body["sha"] = file_sha
    updated = _request("PUT", f"/repos/{owner}/{name}/contents/package.json", token, body)
    return updated["content"]["sha"]


def _request(method: str, path: str, token: str, body: dict | None = None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(
        API + path,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bluedesk-patch",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read().decode()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode()[:400]
        raise GitHubError(f"{method} {path} -> {exc.code} {detail}") from exc
