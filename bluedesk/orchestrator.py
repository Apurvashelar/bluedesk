"""Lead Agent orchestration: the multi-agent "full audit" pipeline and the paid phish scan.

Each step is a plain function that returns one chat message, so Lead can send every
agent's answer as its own bubble and run each step off the event loop. A step never
raises: a failure becomes a line in that agent's message and the pipeline moves on.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Callable, Iterator

CONSENT = "i am authorized to test this target"

# Repo -> the team-owned deployment OffSec may assess during a full audit (still allowlist-checked).
_DEFAULT_DEPLOYMENTS = {"apurvashelar/kyuto-prod": "kyuto-prod.onrender.com"}


def deployments() -> dict[str, str]:
    raw = os.environ.get("AUDIT_DEPLOYMENTS", "").strip()
    if not raw:
        return dict(_DEFAULT_DEPLOYMENTS)
    try:
        parsed = json.loads(raw)
        return {str(k).lower(): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else dict(_DEFAULT_DEPLOYMENTS)
    except ValueError:
        return dict(_DEFAULT_DEPLOYMENTS)


def patch_repos() -> set[str]:
    """Repos Patch Agent may write to. Lead is a public chat agent, so this is the write boundary."""
    raw = os.environ.get("PATCH_REPOS", "apurvashelar/kyuto-prod,apurvashelar/express")
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


@dataclass
class AuditState:
    target: str
    consent: bool
    owner: str = ""
    repo: str = ""
    report: object = None
    flagged: list[dict] = field(default_factory=list)
    pr_number: int = 0
    pr_url: str = ""
    lines: dict[str, str] = field(default_factory=dict)


def _safe(agent: str, fn: Callable[[], str]) -> str:
    try:
        return fn()
    except Exception as exc:  # a step must never take the pipeline down
        return f"{agent}: step failed ({type(exc).__name__}: {exc}). The audit continues."


def _step_vuln(state: AuditState) -> str:
    from bluedesk.skills.repo_scan import format_repo_report, parse_repo_ref, scan_repo

    ref = parse_repo_ref(state.target)
    if ref:
        state.owner, state.repo, _ref = ref
    report = scan_repo(state.target)
    state.report = report
    state.flagged = [p for p in (getattr(report, "packages", None) or []) if p.get("advisories")]
    state.lines["vuln"] = f"{getattr(report, 'verdict', '?')} ({getattr(report, 'score', 0)}/100)"
    return format_repo_report(report, "full")


def _step_intel(state: AuditState) -> str:
    from bluedesk.skills.intel_sources import enrich_one, format_intel

    if not state.flagged:
        state.lines["intel"] = "no dependency IOCs to enrich"
        return "Threat Intel Agent: no flagged dependencies to enrich from this repo."
    blocks = []
    for pkg in state.flagged[:2]:
        version = pkg.get("exact_version") or pkg.get("from") or ""
        blocks.append(format_intel(enrich_one(f"{pkg.get('name')}@{version}", budget_s=10.0)))
    state.lines["intel"] = f"{len(state.flagged)} dependency IOC(s) confirmed"
    return "\n\n".join(blocks)


def _step_offsec(state: AuditState) -> str:
    from bluedesk.logic import allowlisted_host
    from bluedesk.offsec import OffSec

    slug = f"{state.owner}/{state.repo}".lower()
    host = deployments().get(slug, "")
    if not host:
        state.lines["offsec"] = "skipped (no team-owned deployment mapped)"
        return "OffSec Agent: skipped. This repo has no team-owned, allowlisted deployment, so no host was touched."
    if not state.consent:
        state.lines["offsec"] = "skipped (no consent phrase)"
        return (
            f"OffSec Agent: {host} is allowlisted but the consent phrase was missing, so no connection was opened. "
            "Re-run with: full audit <repo> I am authorized to test this target"
        )
    if not allowlisted_host(host):
        state.lines["offsec"] = "refused (not allowlisted)"
        return f"OffSec Agent: refused. {host} is not on the allowlist."
    text = OffSec().assess(host)
    match = re.search(r"grade ([A-F][+-]?)", text)
    state.lines["offsec"] = f"{host} grade {match.group(1)}" if match else f"{host}: see OffSec report"
    return text


def _step_patch(state: AuditState) -> str:
    from bluedesk.patch import Patch

    verdict = str(getattr(state.report, "verdict", "")).upper()
    if not state.flagged:
        if verdict == "MALICIOUS":
            state.lines["patch"] = "no PR: quarantine the repo instead"
            return (
                "Patch Agent: no pull request. The risk is the repository itself, not a dependency pin. "
                "Quarantine it: do not clone, open, or install it."
            )
        state.lines["patch"] = "nothing to pin"
        return "Patch Agent: no malicious or vulnerable pins to fix, so no pull request."
    if not state.owner:
        state.lines["patch"] = "no repo"
        return "Patch Agent: could not tell which GitHub repo to patch."
    slug = f"{state.owner}/{state.repo}"
    if slug.lower() not in patch_repos():
        pins = ", ".join(f"{p.get('name')} {p.get('exact_version') or p.get('from')} -> {p.get('fix') or p.get('to') or '?'}" for p in state.flagged)
        state.lines["patch"] = "fix planned; repo not on the write allowlist"
        return (
            f"Patch Agent: planned fix for {slug}: {pins}. BlueDesk only opens pull requests on repos whose owner "
            "has connected it (write allowlist), so no PR was opened here."
        )
    result = Patch().open_remediation_pr(slug, findings=state.flagged)
    state.pr_number = int(getattr(result, "number", 0) or 0)
    state.pr_url = str(getattr(result, "url", "") or "")
    state.lines["patch"] = state.pr_url or "PR not opened"
    return str(getattr(result, "message", "Patch Agent: no result."))


def _step_review(state: AuditState) -> str:
    from bluedesk.review import Review

    if not state.pr_number:
        state.lines["review"] = "nothing to review"
        return "Review Agent: no pull request to review."
    text = Review().review_pr(f"{state.owner}/{state.repo}", state.pr_number, post=True)
    state.lines["review"] = "REQUEST_CHANGES" if "REQUEST_CHANGES" in text else ("APPROVE" if "APPROVE" in text else "done")
    return text


def _summary(state: AuditState) -> str:
    order = [("vuln", "Vuln"), ("intel", "Threat Intel"), ("offsec", "OffSec"), ("patch", "Patch"), ("review", "Review")]
    rows = [f"- {label} Agent: {state.lines.get(key, 'not run')}" for key, label in order]
    tail = ""
    slug = f"{state.owner}/{state.repo}".lower()
    host = deployments().get(slug, "")
    if host:
        tail = (
            f"\nNext: a paid ARTEX autonomous pentest of {host} (0.1 testnet FET): "
            f"deep scan {host} I am authorized to test this target"
        )
    return "Lead Agent: full audit complete.\n" + "\n".join(rows) + tail


STEPS: list[tuple[str, Callable[[AuditState], str]]] = [
    ("Vuln Agent", _step_vuln),
    ("Threat Intel Agent", _step_intel),
    ("OffSec Agent", _step_offsec),
    ("Patch Agent", _step_patch),
    ("Review Agent", _step_review),
]


def audit_intro(target: str, consent: bool) -> str:
    gate = "consent recorded" if consent else "no consent phrase, so OffSec will not touch any host"
    return (
        f"Lead Agent: full audit of {target} ({gate}).\n"
        "Pipeline: Vuln Agent (code + dependencies) -> Threat Intel Agent (IOC enrichment) -> "
        "OffSec Agent (passive web baseline) -> Patch Agent (remediation PR) -> Review Agent (PR review). "
        "Each agent reports below."
    )


def run_audit(target: str, consent: bool) -> Iterator[str]:
    """Yield one chat message per agent, then a summary. Lead runs each next() in a worker thread."""
    state = AuditState(target=target.strip(), consent=consent)
    for agent, step in STEPS:
        yield _safe(agent, lambda step=step: step(state))
        verdict = str(getattr(state.report, "verdict", "")).upper()
        if agent == "Vuln Agent" and verdict == "ERROR":
            yield f"Lead Agent: stopping. Vuln Agent could not read {target}: {getattr(state.report, 'error', '')}"
            return
    yield _summary(state)


def audit_target(raw: str) -> tuple[str, bool]:
    """'full audit <repo> [consent]' or 'audit <repo> [consent]' -> (target, consent)."""
    lowered = raw.lower()
    consent = CONSENT in lowered
    rest = raw
    for prefix in ("full audit", "audit"):
        if lowered.startswith(prefix):
            rest = raw[len(prefix):]
            break
    index = rest.lower().find(CONSENT)
    if index != -1:
        rest = rest[:index]
    return rest.strip(" \t,;:-"), consent


def phish_paid_report(raw_email: str) -> str:
    """Paid tier: full analysis plus multi-source threat intel enrichment of every extracted IOC."""
    from bluedesk.phish import Phish
    from bluedesk.skills.intel_sources import enrich_lines

    return Phish().analyze(raw_email, enrich=enrich_lines)
