"""Checklist review of a dependency-remediation pull request.

Deterministic, rule-per-line checks in the style of danger.js ``Dangerfile``
rules and reviewdog's per-check reporting: every rule is a named pass/fail line
with a reason, and the verdict is APPROVE only if all of them pass. The rules
are about supply-chain hygiene for an npm security PR:

a. only dependency manifests/lockfiles changed;
b. every known-malicious version is gone from the head package.json (and lockfile);
c. no new git/URL/tarball/file dependencies and no new install-time scripts;
d. every changed dependency spec is an exact pin (and the lockfile agrees).

On top of the four checks, every PR also runs the diff rules in
``bluedesk.skills.review_rules`` (code and secrets, added lines only) and
``bluedesk.skills.review_supply`` (npm and GitHub Actions, OpenSSF Scorecard
style). Any high or critical finding turns the verdict into REQUEST_CHANGES;
medium and low findings are listed as notes on an APPROVE.

Pure functions; the GitHub calls live in ``bluedesk.review``.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from bluedesk.logic import rereview
from bluedesk.skills.remediation import DEP_BLOCKS, is_exact
from bluedesk.skills.review_rules import ALL_CODE_RULES, Finding, parse_files, scan_code, sort_findings
from bluedesk.skills.review_supply import SUPPLY_RULES, scan_supply_chain

MANIFESTS = frozenset({"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"})
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_NON_REGISTRY = re.compile(
    r"^(?:git\+|git:|git@|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|npm:)"
    r"|\.(?:tgz|tar\.gz|tar)(?:$|[?#])"
    r"|^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.*)?$",
    re.IGNORECASE,
)
REGISTRY_PREFIX = "https://registry.npmjs.org/"
CHECKLIST_COUNT = 4
DIFF_RULE_COUNT = len(ALL_CODE_RULES) + len(SUPPLY_RULES)
TOTAL_CHECKS = CHECKLIST_COUNT + DIFF_RULE_COUNT


@dataclass(frozen=True)
class Check:
    key: str
    title: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class PrReview:
    verdict: str  # "APPROVE" or "REQUEST_CHANGES"
    checks: tuple[Check, ...]
    findings: tuple[Finding, ...] = ()
    added_lines: int = 0
    rules_error: bool = False

    @property
    def passed(self) -> int:
        return sum(1 for c in self.checks if c.ok)

    @property
    def blocking(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.blocking)

    @property
    def total_checks(self) -> int:
        return TOTAL_CHECKS


def _deps(pkg: dict | None) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    for block in DEP_BLOCKS:
        deps = (pkg or {}).get(block)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                out[(block, name)] = spec if isinstance(spec, str) else repr(spec)
    return out


def _changed_specs(base_pkg: dict | None, head_pkg: dict | None) -> dict[tuple[str, str], str]:
    base, head = _deps(base_pkg), _deps(head_pkg)
    return {key: spec for key, spec in head.items() if base.get(key) != spec}


def _lock_versions(lock: dict | None) -> dict[str, set[str]]:
    versions: dict[str, set[str]] = {}
    if not isinstance(lock, dict):
        return versions
    packages = lock.get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            if "node_modules/" in key and isinstance(entry, dict) and isinstance(entry.get("version"), str):
                versions.setdefault(key.rsplit("node_modules/", 1)[1], set()).add(entry["version"])

    def walk(deps):
        if not isinstance(deps, dict):
            return
        for name, entry in deps.items():
            if isinstance(entry, dict):
                if isinstance(entry.get("version"), str):
                    versions.setdefault(name, set()).add(entry["version"])
                walk(entry.get("dependencies"))

    walk(lock.get("dependencies"))
    return versions


def _added_lines(files: list[dict], basename: str) -> list[str]:
    lines: list[str] = []
    for f in files:
        if posixpath.basename(f.get("filename", "")) == basename:
            for line in (f.get("patch") or "").splitlines():
                if line.startswith("+") and not line.startswith("+++"):
                    lines.append(line[1:])
    return lines


def evaluate(
    files: list[dict],
    base_pkg: dict | None,
    head_pkg: dict | None,
    head_lock: dict | None = None,
) -> PrReview:
    """Run the four checks. ``files`` is GitHub's ``GET /pulls/{n}/files`` payload."""
    checks: list[Check] = []

    # (a) only dependency manifests changed
    names = [f.get("filename", "") for f in files]
    others = [n for n in names if posixpath.basename(n) not in MANIFESTS]
    checks.append(
        Check(
            "manifests_only",
            "Only dependency manifests changed",
            bool(names) and not others,
            ("touched: " + ", ".join(names)) if not others else "non-manifest files: " + ", ".join(others),
        )
    )

    # (b) previously flagged malicious versions are gone
    flagged = list(rereview(base_pkg or {}).findings)
    still = list(rereview(head_pkg or {}).findings)
    lock_bad = []
    for name, versions in _lock_versions(head_lock).items():
        for version in sorted(versions):
            if not rereview({"dependencies": {name: version}}).clean:
                lock_bad.append(f"{name}@{version} (lockfile)")
    bad = [f"{p.package}@{p.from_version} ({', '.join(p.advisory_ids)})" for p in still] + lock_bad
    if head_pkg is None:
        b_ok, b_detail = False, "head package.json is missing or unreadable"
    elif bad:
        b_ok, b_detail = False, "still present: " + ", ".join(bad)
    else:
        head_deps = _deps(head_pkg)
        gone = [
            f"{p.package} {p.from_version} -> {next((s for (b, n), s in head_deps.items() if n == p.package), 'removed')}"
            for p in flagged
        ]
        b_ok, b_detail = True, ("fixed: " + ", ".join(gone)) if gone else "no known-malicious versions on base or head"
    checks.append(Check("malicious_gone", "Every flagged malicious version is gone", b_ok, b_detail))

    # (c) no new git/URL/tarball deps or install scripts
    changed = _changed_specs(base_pkg, head_pkg)
    risky = [f"{name}: {spec}" for (_block, name), spec in changed.items() if _NON_REGISTRY.search(spec.strip())]
    base_scripts = (base_pkg or {}).get("scripts") or {}
    head_scripts = (head_pkg or {}).get("scripts") or {}
    if isinstance(base_scripts, dict) and isinstance(head_scripts, dict):
        for hook in INSTALL_SCRIPTS:
            if hook in head_scripts and head_scripts.get(hook) != base_scripts.get(hook):
                risky.append(f"scripts.{hook} added/changed: {head_scripts[hook]}")
    for line in _added_lines(files, "package-lock.json") + _added_lines(files, "npm-shrinkwrap.json"):
        m = re.search(r'"resolved"\s*:\s*"([^"]+)"', line)
        if m and not m.group(1).startswith(REGISTRY_PREFIX):
            risky.append(f"lockfile resolves outside the npm registry: {m.group(1)}")
        if re.search(r'"hasInstallScript"\s*:\s*true', line):
            risky.append("lockfile adds a package with an install script")
    checks.append(
        Check(
            "no_new_sources",
            "No new git/URL/tarball deps or install scripts",
            not risky,
            "; ".join(risky) if risky else "all changed specs resolve from the npm registry; no install hooks added",
        )
    )

    # (d) exact pins (and lockfile agrees)
    loose = [f"{name}: {spec}" for (_block, name), spec in changed.items() if not is_exact(spec)]
    mismatch = []
    lock_versions = _lock_versions(head_lock)
    if head_lock is not None:
        for (_block, name), spec in changed.items():
            if is_exact(spec) and name in lock_versions and spec not in lock_versions[name]:
                mismatch.append(f"{name}: package.json {spec}, lockfile {', '.join(sorted(lock_versions[name]))}")
    pinned = [f"{name}@{spec}" for (_block, name), spec in changed.items() if is_exact(spec)]
    d_problems = [f"not exact: {x}" for x in loose] + [f"lockfile disagrees: {x}" for x in mismatch]
    checks.append(
        Check(
            "exact_pins",
            "Changed versions are exact pins",
            not d_problems,
            "; ".join(d_problems)
            if d_problems
            else (("exact: " + ", ".join(pinned)) if pinned else "no dependency specs changed")
            + ("" if head_lock is not None else " (no lockfile in repo)"),
        )
    )

    # diff rules: code + secrets + supply chain / CI, added lines only
    try:
        diffs = parse_files(files)
        findings = sort_findings(scan_code(diffs) + scan_supply_chain(diffs, base_pkg, head_pkg, head_lock))
        added = sum(len(d.added) for d in diffs)
        rules_error = False
    except Exception:  # noqa: BLE001 - the checklist verdict must survive a rule bug
        findings, added, rules_error = [], 0, True

    ok = all(c.ok for c in checks) and not any(f.blocking for f in findings)
    return PrReview("APPROVE" if ok else "REQUEST_CHANGES", tuple(checks), tuple(findings), added, rules_error)


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("`", "'").replace("\n", " ")


def render_markdown(review: PrReview, head_sha: str = "") -> str:
    """GitHub review body: checks table plus findings table (danger.js / reviewdog style)."""
    blocking = review.blocking
    lines = [
        "<!-- bluedesk:review -->",
        f"## BlueDesk Review Agent: **{review.verdict}**",
        "",
        f"{review.passed}/{len(review.checks)} checklist checks passed and {len(review.findings)} finding(s) "
        f"({len(blocking)} blocking) from {TOTAL_CHECKS} security checks"
        + (f" on head `{head_sha[:7]}`" if head_sha else "")
        + f" ({review.added_lines} added lines scanned).",
        "",
        "| | Check | Result |",
        "|---|---|---|",
    ]
    for c in review.checks:
        lines.append(f"| {'pass' if c.ok else 'FAIL'} | {_md(c.title)} | {_md(c.detail)} |")
    lines.append(
        (f"| {'pass' if not review.findings else ('FAIL' if blocking else 'notes')} | "
        f"{DIFF_RULE_COUNT} diff rules (code, secrets, supply chain, CI) | "
        f"{len(review.findings)} finding(s), {len(blocking)} high/critical |")
        if not review.rules_error
        else f"| FAIL | {DIFF_RULE_COUNT} diff rules | diff rules did not run (internal error) |"
    )
    if review.findings:
        lines += ["", "### Findings", "", "| Severity | Location | Rule | CWE | Fix |", "|---|---|---|---|---|"]
        for f in review.findings[:50]:
            lines.append(f"| {f.severity} | `{_md(f.where)}` | {f.rule_id}: {_md(f.title)} | {f.cwe} | {_md(f.fix)} |")
        if len(review.findings) > 50:
            lines.append(f"| | | {len(review.findings) - 50} more not shown | | |")
    lines += [
        "",
        "Posted as a comment review: GitHub does not let a token approve its own pull request, so the verdict is in this body."
        if review.verdict == "APPROVE"
        else "Requesting changes: fix the failed checks and high/critical findings above before merging.",
        "",
        "---",
        "_BlueDesk Review Agent is a separate deterministic pass; it did not write this patch. "
        "Checklist style after danger.js and reviewdog; code rules inspired by Semgrep community rules; "
        "secret patterns from gitleaks (MIT); CI rules after OpenSSF Scorecard._",
    ]
    return "\n".join(lines)


def render_chat(review: PrReview) -> str:
    def short(text: str) -> str:
        return text if len(text) <= 200 else text[:197] + "..."

    return "\n".join(f"- {'Pass' if c.ok else 'FAIL'}: {c.title}. {short(c.detail)}" for c in review.checks)


def render_findings(findings, limit: int = 8) -> str:
    return "\n".join(
        f"- {f.severity.upper()} {f.rule_id} at {f.where} ({f.cwe}): {f.title}." for f in list(findings)[:limit]
    )


def render_fixes(findings, limit: int = 5) -> str:
    seen: list[str] = []
    for f in findings:
        if f.fix not in seen:
            seen.append(f.fix)
    return "\n".join(f"- {fix}" for fix in seen[:limit])
