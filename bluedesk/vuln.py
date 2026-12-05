"""Vuln Agent: npm identity check. OSV facts only. Never installs the tree."""

from __future__ import annotations

from bluedesk.logic import Pin, RepoVerdict, classify_packages, scan_repo_source, supply_report

NAME = "Vuln Agent"


class Vuln:
    name = NAME

    def classify(self, package_json: dict) -> list[Pin]:
        return classify_packages(package_json)

    def report(self, package_json: dict) -> str:
        return f"{self.name}:\n{supply_report(self.classify(package_json))}"

    def scan_source(self, files: dict[str, str]) -> RepoVerdict:
        return scan_repo_source(files)

    def report_source(self, files: dict[str, str]) -> str:
        result = self.scan_source(files)
        lines = [f"{self.name}: {result.verdict}"]
        for hit in result.hits:
            where = f"{hit.file} label={hit.label}" if hit.label else hit.file
            lines.append(f"Rule: {hit.rule}")
            lines.append(f"File: {where}")
            if hit.decoded_url:
                lines.append(f"Decoded URL: {hit.decoded_url}")
            lines.append(hit.why)
        lines.append(result.remediation)
        return "\n".join(lines)
