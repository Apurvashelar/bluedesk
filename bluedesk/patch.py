"""Patch Agent: open the pin pull request. Versions come from Vuln Agent, not from this class."""

from __future__ import annotations

from bluedesk.github_pr import GitHubConfigError, open_pin_pr

NAME = "Patch Agent"


class Patch:
    name = NAME

    def open_pr(self, package_json: dict) -> str:
        try:
            url = open_pin_pr(package_json)
        except GitHubConfigError as exc:
            return f"{self.name}: {exc}"
        return f"{self.name}: {url}"
