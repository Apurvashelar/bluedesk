"""Review Agent: re-check the file after a pin. Same advisory table, no second opinion model."""

from __future__ import annotations

from bluedesk.logic import ReviewVerdict, rereview

NAME = "Review Agent"


class Review:
    name = NAME

    def review(self, package_json: dict) -> ReviewVerdict:
        return rereview(package_json)

    def report(self, package_json: dict) -> str:
        verdict = self.review(package_json)
        return f"{self.name}: {verdict.summary}"
