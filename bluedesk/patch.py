"""Patch Agent: open the pin pull request. Versions come from Vuln Agent, not from this class."""

from __future__ import annotations

from bluedesk.github_pr import GitHubConfigError, GitHubError, open_pin_pr

NAME = "Patch Agent"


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
        return f"{self.name}: {url}"
