"""Supply-chain and CI rules for a PR diff, in the style of OpenSSF Scorecard.

Rule ideas map to Scorecard checks (Apache-2.0, https://github.com/ossf/scorecard):
Pinned-Dependencies, Token-Permissions and Dangerous-Workflow. The GitHub
Actions checkout and script-injection rules are also inspired by the Semgrep
rules yaml.github-actions.security.pull-request-target-code-checkout and
run-shell-injection (Semgrep Rules License, ideas only, no rule text copied).

Pure functions over the parsed diff plus base/head package.json and head lockfile.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from bluedesk.skills.review_rules import FileDiff, Finding


@dataclass(frozen=True)
class SupplyRule:
    id: str
    severity: str
    cwe: str
    title: str
    fix: str
    source: str


SUPPLY_RULES: tuple[SupplyRule, ...] = (
    SupplyRule("npm-install-script", "high", "CWE-829", "New or changed npm install-time script",
               "Remove the preinstall/install/postinstall/prepare hook or justify it in the PR.",
               "OpenSSF Scorecard Dangerous-Workflow idea; npm install scripts are the top malware vector"),
    SupplyRule("dep-unpinned", "medium", "CWE-1357", "Dependency moved to a version range",
               "Pin the exact version and let the lockfile and Dependabot handle upgrades.",
               "OpenSSF Scorecard Pinned-Dependencies"),
    SupplyRule("dep-latest-or-wildcard", "high", "CWE-1357", "Dependency set to latest/*/empty",
               "Pin an exact, reviewed version.",
               "OpenSSF Scorecard Pinned-Dependencies"),
    SupplyRule("dep-missing-from-lockfile", "medium", "CWE-1357", "New dependency is not in the lockfile",
               "Run npm install and commit the updated package-lock.json with the PR.",
               "npm ci integrity; Scorecard Pinned-Dependencies"),
    SupplyRule("lockfile-drift", "medium", "CWE-494", "Lockfile changed without a package.json change",
               "Explain the lockfile-only change or regenerate it from package.json.",
               "lockfile-lint / supply-chain review practice"),
    SupplyRule("gha-unpinned-action", "medium", "CWE-829", "GitHub Action not pinned to a full commit SHA",
               "Pin uses: owner/action@<40-char SHA> and keep the tag in a comment.",
               "OpenSSF Scorecard Pinned-Dependencies"),
    SupplyRule("gha-write-all-permissions", "high", "CWE-250", "Workflow grants permissions: write-all",
               "Set top-level permissions: contents: read and grant writes per job.",
               "OpenSSF Scorecard Token-Permissions"),
    SupplyRule("gha-missing-permissions", "medium", "CWE-250", "New workflow has no permissions block",
               "Add permissions: contents: read at the top of the workflow.",
               "OpenSSF Scorecard Token-Permissions"),
    SupplyRule("gha-pull-request-target-checkout", "critical", "CWE-829", "pull_request_target checks out the PR head",
               "Use pull_request, or never check out/run PR code in a pull_request_target job.",
               "OpenSSF Scorecard Dangerous-Workflow; semgrep pull-request-target-code-checkout"),
    SupplyRule("gha-secret-echo", "high", "CWE-532", "Secret printed in a workflow run step",
               "Do not echo secrets; pass them via env and let the tool read them.",
               "OpenSSF Scorecard Dangerous-Workflow"),
    SupplyRule("gha-script-injection", "high", "CWE-78", "Untrusted github.event text interpolated into run:",
               "Pass the value through env: and quote \"$VAR\" in the script.",
               "OpenSSF Scorecard Dangerous-Workflow; semgrep run-shell-injection"),
)
_BY_ID = {r.id: r for r in SUPPLY_RULES}

DEP_BLOCKS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")
LOCK_NAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"})

_EXACT = re.compile(r"^=?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_NON_REGISTRY = re.compile(r"^(?:git|github:|gitlab:|bitbucket:|https?:|file:|link:|npm:|workspace:)|/", re.I)
_USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
_SHA = re.compile(r"@[0-9a-f]{40}$")
_PRT_HEAD = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/|github\.event\.number", re.I)
_SECRET_EXPR = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+")
_PRINT = re.compile(r"\b(?:echo|printf|print|cat)\b|Write-(?:Host|Output)", re.I)
_UNTRUSTED = re.compile(
    r"\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|comment\.body|review\.body|review_comment\.body"
    r"|head_commit\.(?:message|author\.(?:name|email))|commits\[?.*?\]?\.(?:message|author)|pages\[?.*?\]?\.page_name|discussion\.(?:title|body))|head_ref)"
)


def _f(rule_id: str, file: str, line: int, snippet: str) -> Finding:
    r = _BY_ID[rule_id]
    s = snippet.strip()
    return Finding(r.id, r.severity, r.cwe, r.title, file, line, s[:140] + ("..." if len(s) > 140 else ""), r.fix, r.source)


def _deps(pkg: dict | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for block in DEP_BLOCKS:
        deps = (pkg or {}).get(block)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                out[name] = spec if isinstance(spec, str) else repr(spec)
    return out


def _line_of(diff: FileDiff | None, needle: str) -> tuple[int, str]:
    if diff:
        for a in diff.added:
            if needle in a.text:
                return a.line, a.text
    return 0, needle


def _is_workflow(name: str) -> bool:
    return bool(re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", name)) or posixpath.basename(name) in ("action.yml", "action.yaml")


def _lock_names(lock: dict | None) -> set[str]:
    names: set[str] = set()
    if not isinstance(lock, dict):
        return names
    for key in (lock.get("packages") or {}):
        if "node_modules/" in key:
            names.add(key.rsplit("node_modules/", 1)[1])
    for key in (lock.get("dependencies") or {}):
        names.add(key)
    return names


def scan_supply_chain(
    diffs: list[FileDiff],
    base_pkg: dict | None,
    head_pkg: dict | None,
    head_lock: dict | None = None,
) -> list[Finding]:
    out: list[Finding] = []
    by_base: dict[str, list[FileDiff]] = {}
    for d in diffs:
        by_base.setdefault(posixpath.basename(d.filename), []).append(d)
    pkg_diffs = by_base.get("package.json", [])
    root_pkg = next((d for d in pkg_diffs if d.filename == "package.json"), pkg_diffs[0] if pkg_diffs else None)
    pkg_name = root_pkg.filename if root_pkg else "package.json"

    # npm manifest rules (only when the PR touches package.json and we could read it)
    if root_pkg is not None and isinstance(head_pkg, dict):
        base_scripts = (base_pkg or {}).get("scripts") or {}
        head_scripts = head_pkg.get("scripts") or {}
        if isinstance(base_scripts, dict) and isinstance(head_scripts, dict):
            for hook in INSTALL_HOOKS:
                if hook in head_scripts and head_scripts.get(hook) != base_scripts.get(hook):
                    line, text = _line_of(root_pkg, f'"{hook}"')
                    out.append(_f("npm-install-script", pkg_name, line, text))
        base_deps, head_deps = _deps(base_pkg), _deps(head_pkg)
        lock_names = _lock_names(head_lock)
        lock_in_pr = any(n in by_base for n in LOCK_NAMES)
        for name, spec in head_deps.items():
            if base_deps.get(name) == spec:
                continue
            s = spec.strip()
            line, text = _line_of(root_pkg, f'"{name}"')
            if s in ("", "*", "x", "latest", "next") or (s.startswith(">=") and "<" not in s):
                out.append(_f("dep-latest-or-wildcard", pkg_name, line, text))
            elif not _EXACT.match(s) and not _NON_REGISTRY.search(s):
                old = base_deps.get(name)
                if old is None or _EXACT.match(old.strip()):
                    out.append(_f("dep-unpinned", pkg_name, line, text))
            if name not in base_deps and head_lock is not None and name not in lock_names and not lock_in_pr:
                out.append(_f("dep-missing-from-lockfile", pkg_name, line, text))

    # lockfile drift
    if not pkg_diffs:
        for lname in sorted(LOCK_NAMES & by_base.keys()):
            for d in by_base[lname]:
                out.append(_f("lockfile-drift", d.filename, 0, "lockfile changed, package.json unchanged"))

    # GitHub Actions
    for d in diffs:
        if not _is_workflow(d.filename):
            continue
        full = d.text
        prt = "pull_request_target" in full
        for a in d.added:
            t = a.text
            if t.lstrip().startswith("#"):
                continue
            m = _USES.match(t)
            if m:
                ref = m.group(1)
                if not ref.startswith("./") and not ref.startswith("docker://") and not _SHA.search(ref):
                    out.append(_f("gha-unpinned-action", d.filename, a.line, t))
                elif ref.startswith("docker://") and "@sha256:" not in ref:
                    out.append(_f("gha-unpinned-action", d.filename, a.line, t))
            if re.search(r"^\s*permissions:\s*write-all\b", t):
                out.append(_f("gha-write-all-permissions", d.filename, a.line, t))
            if prt and _PRT_HEAD.search(t):
                out.append(_f("gha-pull-request-target-checkout", d.filename, a.line, t))
            if _SECRET_EXPR.search(t) and _PRINT.search(t):
                out.append(_f("gha-secret-echo", d.filename, a.line, t))
            # run: lines and run-block continuation lines; env:/with: keys are the safe pattern
            if _UNTRUSTED.search(t) and (re.match(r"^\s*-?\s*run:", t) or not re.match(r"^\s*-?\s*[\w-]+:\s", t)):
                out.append(_f("gha-script-injection", d.filename, a.line, t))
        if d.status == "added" and "/workflows/" in d.filename and not re.search(r"^\s*permissions:", full, re.M):
            out.append(_f("gha-missing-permissions", d.filename, 1, "no permissions: block in new workflow"))
    return out
