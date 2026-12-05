"""Specialist + Tribunal: run a specialist skill, then let three LLM sub-agents debate its verdict.

Each specialist (Phish, Vuln, Review) is deterministic. Its verdict then goes to the Tribunal:
an Advocate and a Devil's Advocate argue in parallel and a Judge rules (bluedesk.skills.tribunal).
Known-bad evidence (local IOC hit, threat-intel hit, MAL- advisory, critical code finding) sets a
hard floor, so the panel can never clear it. Every function here returns chat text and never raises.
"""

from __future__ import annotations

import os
import re
from typing import Callable

_CRITICAL_PHISH_RULES = {"LOCAL_IOC", "INTEL_HIT"}


def enabled() -> bool:
    return os.environ.get("TRIBUNAL", "1") != "0"


def _panel(kind: str, subject: str, verdict: str, evidence: str, hard_floor: bool) -> str:
    if not enabled():
        return ""
    try:
        from bluedesk.skills.tribunal import deliberate, format_deliberation

        return "\n\n" + format_deliberation(deliberate(kind, subject, verdict, evidence, hard_floor=hard_floor))
    except Exception:
        return ""


def phish(raw: str | bytes, enrich: Callable[[list[str]], list[str]] | None = None, detail: str = "full") -> str:
    from bluedesk.skills.phish_analysis import analyze, format_report

    try:
        report = analyze(raw, enrich=enrich)
        text = format_report(report, detail)
    except Exception as exc:
        return f"Phish Agent: could not analyze that input ({type(exc).__name__})."
    # Attacker-controlled text reaches the panel, so a deterministic "malicious" can never be argued down.
    floor = any(f.rule_id in _CRITICAL_PHISH_RULES for f in report.findings) or report.score >= 70
    subject = f"email from {report.sender or 'unknown sender'}" + (f", subject '{report.subject[:80]}'" if report.subject else "")
    if report.input_kind in {"text", "url"} and not report.findings:
        return text
    return text + _panel("phish", subject, report.verdict, text, floor)


def repo(target: str, detail: str = "full") -> str:
    from bluedesk.skills.repo_scan import format_repo_report, scan_repo

    try:
        report = scan_repo(target)
        text = format_repo_report(report, detail)
    except Exception as exc:
        return f"Vuln Agent: could not scan {target} ({type(exc).__name__})."
    if report.verdict == "ERROR":
        return text
    floor = report.verdict == "MALICIOUS" or any(f.severity == "critical" for f in report.findings) or any(
        any(str(a).startswith("MAL-") for a in (p.get("advisories") or [])) for p in report.packages
    )
    return text + _panel("repo", report.target or target, report.verdict, text, floor)


def review(text: str, number: int) -> str:
    match = re.search(r"\b(APPROVE|REQUEST_CHANGES)\b", text)
    if not match:
        return text
    return text + _panel("pr_review", f"PR #{number}", match.group(1), text, False)
