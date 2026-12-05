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
    gaps: list[str] = field(default_factory=list)
    lines: dict[str, str] = field(default_factory=dict)


def _safe(agent: str, fn: Callable[[], str]) -> str:
    try:
        return fn()
    except Exception as exc:  # a step must never take the pipeline down
        return f"**{agent}: step failed** ({type(exc).__name__}: {exc}). The audit continues with the next agent."


def _step_vuln(state: AuditState) -> str:
    from bluedesk.skills.repo_scan import format_repo_report, parse_repo_ref, scan_repo

    ref = parse_repo_ref(state.target)
    if ref:
        state.owner, state.repo, _ref = ref
    report = scan_repo(state.target)
    state.report = report
    state.flagged = [p for p in (getattr(report, "packages", None) or []) if p.get("advisories")]
    state.lines["vuln"] = f"{getattr(report, 'verdict', '?')} ({getattr(report, 'score', 0)}/100)"
    from bluedesk.panel import _panel

    text = format_repo_report(report, "full")
    if str(getattr(report, "verdict", "")).upper() in {"", "ERROR"}:
        return text
    floor = str(report.verdict).upper() == "MALICIOUS" or any(getattr(f, "severity", "") == "critical" for f in getattr(report, "findings", []) or [])
    return text + _panel("repo", f"{state.owner}/{state.repo}", report.verdict, text, floor)


def _step_intel(state: AuditState) -> str:
    from bluedesk.skills.intel_sources import enrich_one, format_intel

    if not state.flagged:
        state.lines["intel"] = "no dependency IOCs to enrich"
        return "**Threat Intel Agent: nothing to check.** The repository has no flagged dependencies to look up."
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
        return ("**OffSec Agent: skipped.** This repository has no team-owned, allowlisted deployment. "
                "We did not connect to any host.")
    if not state.consent:
        state.lines["offsec"] = "skipped (no consent phrase)"
        return (
            f"**OffSec Agent: skipped.** `{host}` is allowlisted, but the consent phrase was missing, so no connection was opened. "
            "To include it, send `full audit <repo> I am authorized to test this target`."
        )
    if not allowlisted_host(host):
        state.lines["offsec"] = "refused (not allowlisted)"
        return f"**OffSec Agent: refused.** `{host}` is not on the allowlist, so we did not scan it."
    text = OffSec().assess(host)
    match = re.search(r"grade ([A-F][+-]?)", text)
    state.lines["offsec"] = f"{host} grade {match.group(1)}" if match else f"{host}: see OffSec report"
    missing = [line.lower() for line in text.splitlines() if "missing" in line.lower() or "not set" in line.lower()]
    gaps = [name for name, needle in (("HSTS", "strict-transport-security"), ("CSP", "content-security-policy"))
            if any(needle in line for line in missing)]
    state.gaps = gaps
    return text


def _step_patch(state: AuditState) -> str:
    from bluedesk.patch import Patch

    verdict = str(getattr(state.report, "verdict", "")).upper()
    if not state.flagged:
        if verdict == "MALICIOUS":
            state.lines["patch"] = "no PR: quarantine the repo instead"
            return (
                "**Patch Agent: no pull request.** The risk is the repository itself, not a dependency pin. "
                "Quarantine it. Do not clone, open or install it."
            )
        state.lines["patch"] = "nothing to pin"
        return _clean_patch_report(state)
    if not state.owner:
        state.lines["patch"] = "no repo"
        return "**Patch Agent: no pull request.** We could not tell which GitHub repository to patch."
    slug = f"{state.owner}/{state.repo}"
    if slug.lower() not in patch_repos():
        pins = ", ".join(f"{p.get('name')} {p.get('exact_version') or p.get('from')} -> {p.get('fix') or p.get('to') or '?'}" for p in state.flagged)
        state.lines["patch"] = "fix planned; repo not on the write allowlist"
        try:
            from bluedesk.skills.patch_plan import plan_remediation

            planned = plan_remediation(state.flagged, slug=slug)
            if planned.get("text"):
                return planned["text"] + (
                    "\n\nBlueDesk opens pull requests only on repositories whose owner connected it, so no PR was opened here."
                )
        except Exception:
            pass
        return (
            f"**Patch Agent: fix planned** for `{slug}`: {pins}. BlueDesk opens pull requests only on repositories "
            "whose owner connected it, so no PR was opened here. Apply these pins by hand."
        )
    result = Patch().open_remediation_pr(slug, findings=state.flagged)
    state.pr_number = int(getattr(result, "number", 0) or 0)
    state.pr_url = str(getattr(result, "url", "") or "")
    state.lines["patch"] = state.pr_url or "PR not opened"
    return str(getattr(result, "message", "Patch Agent: no result."))


def _clean_patch_report(state: AuditState) -> str:
    """No fix is needed: say what was checked and what keeps the repository safe."""
    report = state.report
    packages = list(getattr(report, "packages", []) or [])
    files = int(getattr(report, "files_scanned", 0) or 0)
    slug = f"{state.owner}/{state.repo}" if state.owner else state.target
    ranged = [p for p in packages if str(p.get("spec", "")).startswith(("^", "~", ">", "*")) or p.get("spec") in {"latest", "x"}]
    source = "OSV.dev" if any(p.get("osv") == "checked" for p in packages) else "the BlueDesk advisory table"
    lines = [f"**Patch Agent: no fix needed** for `{slug}`."]
    if packages:
        lines.append(
            f"I checked {len(packages)} npm dependencies in {files} files against {source} and the list of "
            "known-hijacked releases. None is malicious or has a known vulnerability, so there is nothing to pin."
        )
    else:
        lines.append(
            f"I scanned {files} files and found no npm manifest with dependencies to pin. "
            "There is no dependency fix to open."
        )
    lines += ["", "**Keep it that way**"]
    steps = []
    if ranged:
        names = ", ".join(f"`{p.get('name')}` ({p.get('spec')})" for p in ranged[:4])
        steps.append(
            f"{len(ranged)} dependencies use version ranges, for example {names}. A hijacked release inside a range "
            "installs on the next fresh build. Commit the lockfile and install with `npm ci`."
        )
    else:
        steps.append("Commit the lockfile and install with `npm ci`, so a new release never enters a build unreviewed.")
    steps += [
        "Turn on Dependabot alerts so a new advisory against these versions reaches you the same day.",
        "Run `npm audit signatures` in CI to reject packages without registry signatures.",
        "Send me the repository again after the next dependency change, or ask Lead for a full audit.",
    ]
    lines += [f"{i}. {step}" for i, step in enumerate(steps, 1)]
    return "\n".join(lines)


def _step_review(state: AuditState) -> str:
    from bluedesk.review import Review

    if not state.pr_number:
        state.lines["review"] = "nothing to review"
        return "**Review Agent: nothing to review.** No pull request was opened."
    from bluedesk.panel import review as with_panel

    text = with_panel(Review().review_pr(f"{state.owner}/{state.repo}", state.pr_number, post=True), state.pr_number)
    state.lines["review"] = "REQUEST_CHANGES" if "REQUEST_CHANGES" in text else ("APPROVE" if "APPROVE" in text else "done")
    return text


def _executive(state: AuditState, host: str) -> str:
    """One plain paragraph built from what each step actually reported."""
    name = state.repo or state.target
    verdict = str(getattr(state.report, "verdict", "")).upper()
    names = [str(p.get("name")) for p in state.flagged[:3]]
    bad = [p for p in state.flagged if p.get("malicious") or any(str(a).startswith("MAL-") for a in p.get("advisories", []))]
    out = []
    if verdict == "MALICIOUS" and state.flagged:
        word = "hijacked" if bad else "vulnerable"
        count = {1: "one", 2: "two", 3: "three"}.get(len(state.flagged), str(len(state.flagged)))
        out.append(f"{name} ships {count} {word} npm release{'s' if len(state.flagged) > 1 else ''} ({', '.join(names)}).")
    elif verdict == "MALICIOUS":
        out.append(f"{name} contains malware. Quarantine it and do not run it.")
    elif verdict == "SUSPICIOUS":
        out.append(f"{name} has risky code that needs a human review.")
    elif state.flagged:
        out.append(f"{name} pins {len(state.flagged)} vulnerable package{'s' if len(state.flagged) > 1 else ''} ({', '.join(names)}).")
    elif verdict:
        out.append(f"{name} shows no malicious code or bad pins.")
    review = state.lines.get("review", "")
    if state.pr_number:
        tail = {"APPROVE": ", and Review Agent approved it.", "REQUEST_CHANGES": ", and Review Agent asked for changes."}
        out.append(f"Patch Agent opened PR #{state.pr_number} with the fix" + tail.get(review, "."))
    elif state.flagged:
        out.append("Patch Agent planned the fix but opened no PR. Apply the pins by hand.")
    grade = re.search(r"grade ([A-F][+-]?)", state.lines.get("offsec", ""))
    if grade:
        if state.gaps:
            out.append(f"The live site {host} scores grade {grade.group(1)} and lacks {' and '.join(state.gaps)}. Fix those headers next.")
        else:
            out.append(f"The live site {host} scores grade {grade.group(1)}.")
    return " ".join(out)


def _summary(state: AuditState) -> str:
    order = [("vuln", "Vuln"), ("intel", "Threat Intel"), ("offsec", "OffSec"), ("patch", "Patch"), ("review", "Review")]
    rows = [f"- {label} Agent: {state.lines.get(key, 'not run')}" for key, label in order]
    slug = f"{state.owner}/{state.repo}".lower()
    host = deployments().get(slug, "")
    text = f"**Lead Agent: full audit complete** for `{state.target}`\n\n" + "\n".join(rows)
    if host:
        text += (f"\n\nOptional next step: run a paid ARTEX autonomous pentest of `{host}` (0.1 testnet FET). "
                 f"Send `deep scan {host} I am authorized to test this target`.")
    summary = _executive(state, host)
    if summary:
        text += "\n\n**Executive summary**\n" + summary
    return text


STEPS: list[tuple[str, Callable[[AuditState], str]]] = [
    ("Vuln Agent", _step_vuln),
    ("Threat Intel Agent", _step_intel),
    ("OffSec Agent", _step_offsec),
    ("Patch Agent", _step_patch),
    ("Review Agent", _step_review),
]


def audit_intro(target: str, consent: bool) -> str:
    gate = ("Consent is recorded." if consent
            else "There is no consent phrase, so OffSec Agent will not connect to any host.")
    return (
        f"**Lead Agent: full audit started** for `{target}`. {gate}\n\n"
        "Pipeline: Vuln Agent scans code and dependencies. Threat Intel Agent checks flagged packages. "
        "OffSec Agent runs a passive web baseline. Patch Agent opens a fix PR. Review Agent reviews it.\n\n"
        "Each agent reports below."
    )


def run_audit(target: str, consent: bool) -> Iterator[str]:
    """Yield one chat message per agent, then a summary. Lead runs each next() in a worker thread."""
    state = AuditState(target=target.strip(), consent=consent)
    for agent, step in STEPS:
        yield _safe(agent, lambda step=step: step(state))
        verdict = str(getattr(state.report, "verdict", "")).upper()
        if agent == "Vuln Agent" and verdict == "ERROR":
            yield f"**Lead Agent: audit stopped.** Vuln Agent could not read `{target}`: {getattr(state.report, 'error', '')}"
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
    rest = rest.strip(" \t,;:-.")
    if " " in rest:
        # Plain-language request ("Run a full security audit of owner/repo."): take the repository reference.
        import re

        match = re.search(r"(?:https?://)?(?:www\.)?github\.com/[\w.-]+/[\w.-]+|\b[\w-]+/[\w.-]+\b", rest)
        rest = match.group(0).rstrip(".") if match else ""
    return rest, consent


def phish_paid_report(raw_email: str) -> str:
    """Paid tier: full analysis plus multi-source threat intel enrichment of every extracted IOC."""
    from bluedesk.phish import Phish
    from bluedesk.skills.intel_sources import enrich_lines

    from bluedesk.panel import phish

    return phish(raw_email, enrich=enrich_lines)
