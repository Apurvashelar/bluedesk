"""gitleaks-compatible secret scanner for the Vuln agent. Stdlib only, never executes anything.

Rules: gitleaks default config (MIT License, https://github.com/gitleaks/gitleaks, config/gitleaks.toml),
converted to Python `re` in bluedesk/skills/vuln_gitleaks_rules.py. This module applies them the way
gitleaks does: keyword prefilter, regex, secret group, Shannon-entropy floor, the global allowlist
(paths, regexes, stopwords) and each rule's own allowlists. On top of that it adds the allowlist ideas
an AppSec team uses to keep noise down: lockfiles, test fixtures, and placeholder values.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from bluedesk.skills.vuln_gitleaks_rules import GLOBAL_ALLOWLIST, RULES, SKIPPED

MAX_SCAN_BYTES = 512 * 1024  # per file; bigger files are almost always bundles or data dumps
MAX_LINE = 4000  # minified lines are skipped; gitleaks rules target hand-written config and code
MAX_HITS_PER_FILE = 20


@dataclass(frozen=True)
class SecretHit:
    rule_id: str
    description: str
    line: int
    secret: str  # raw value, never shown to users; use .redacted
    severity: str
    cwe: str = "CWE-798"
    mitre: str = "T1552.001"

    @property
    def redacted(self) -> str:
        return redact_value(self.secret)


def redact_value(secret: str) -> str:
    """First 4 characters and ***, as the report shows it."""
    return (secret or "")[:4] + "***"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _compile(rx: str) -> re.Pattern | None:
    try:
        return re.compile(rx)
    except re.error:
        return None


@dataclass
class _Rule:
    rule_id: str
    description: str
    regex: re.Pattern
    keywords: tuple[str, ...]
    entropy: float
    secret_group: int
    path: re.Pattern | None
    allowlists: tuple[dict, ...]
    multiline: bool
    severity: str


# Lower-signal rule families. Everything else (cloud, VCS, payment, private keys, SaaS tokens) is high.
_LOW_HINTS = ("client-id", "-public-key", "publishable", "-site-key", "sitekey")
_MEDIUM_HINTS = ("generic-api-key", "jwt", "curl-auth", "-test-", "sandbox", "sumologic-access-id")
_CRITICAL = frozenset(
    {"private-key", "aws-access-token", "gcp-service-account", "github-pat", "github-fine-grained-pat",
     "github-app-token", "gitlab-pat", "stripe-access-token", "npm-access-token", "pypi-upload-token",
     "anthropic-api-key", "anthropic-admin-api-key", "openai-api-key", "slack-bot-token", "slack-user-token"}
)


def _severity(rule_id: str) -> str:
    if rule_id in _CRITICAL:
        return "critical"
    if any(h in rule_id for h in _LOW_HINTS):
        return "low"
    if any(h in rule_id for h in _MEDIUM_HINTS):
        return "medium"
    return "high"


def _load() -> tuple[list[_Rule], int]:
    rules: list[_Rule] = []
    failed = 0
    for spec in RULES:
        rx = _compile(spec["regex"])
        path = _compile(spec["path"]) if spec.get("path") else None
        if rx is None or (spec.get("path") and path is None):
            failed += 1
            continue
        allows = []
        for allow in spec.get("allowlists", ()):
            allows.append({
                "regexes": [p for p in (_compile(x) for x in allow.get("regexes", ())) if p],
                "paths": [p for p in (_compile(x) for x in allow.get("paths", ())) if p],
                "stopwords": tuple(w.lower() for w in allow.get("stopwords", ())),
                "target": allow.get("regexTarget", "secret"),
                "and": allow.get("condition", "OR").upper() == "AND",
            })
        rules.append(_Rule(
            spec["id"], spec["description"], rx, tuple(spec.get("keywords", ())), float(spec.get("entropy") or 0),
            int(spec.get("secret_group") or 0), path, tuple(allows),
            "[\\s\\S" in spec["regex"] or "(?s" in spec["regex"], _severity(spec["id"]),
        ))
    return rules, failed


_RULES, _FAILED = _load()
_GLOBAL_PATHS = [p for p in (_compile(x) for x in GLOBAL_ALLOWLIST.get("paths", ())) if p]
_GLOBAL_REGEXES = [p for p in (_compile(x) for x in GLOBAL_ALLOWLIST.get("regexes", ())) if p]
_GLOBAL_STOPWORDS = tuple(w.lower() for w in GLOBAL_ALLOWLIST.get("stopwords", ()))

RULE_COUNT = len(_RULES)
SKIPPED_COUNT = len(SKIPPED) + _FAILED  # path-only rules plus any regex Python could not compile

# AppSec allowlist on top of gitleaks: lockfiles, tests and fixtures, docs examples.
_LOCKFILES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock",
                        "bun.lockb", "composer.lock", "cargo.lock", "gemfile.lock", "poetry.lock", "pipfile.lock"})
_TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|spec|specs|fixtures?|testdata|test-data|mocks?|examples?|samples?)/"
    r"|(?:^|/)[^/]*[._-](?:test|spec|fixture|mock|example|sample)s?\.[a-z0-9]+$"
    r"|\.(?:snap|md|rst|txt|example|sample|template|dist)$",
    re.I,
)
_PLACEHOLDER = re.compile(
    r"example|xxxx|\*{3}|<[^>]*>|your[_-]?|changeme|change[_-]me|dummy|sample|placeholder|redacted|"
    r"fake|insert[_-]|replace[_-]?me|todo|test[_-]?key|0{8}|1234567890|abcdef(?:gh|12)|\$\{|\{\{|%s",
    re.I,
)


def is_allowlisted_path(path: str) -> bool:
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    if base in _LOCKFILES or low.endswith((".min.js", ".map")):
        return True
    if _TEST_PATH.search(low):
        return True
    return any(p.search(path) for p in _GLOBAL_PATHS)


def is_placeholder(secret: str) -> bool:
    return bool(_PLACEHOLDER.search(secret or ""))


def _secret_of(rule: _Rule, match: re.Match) -> str:
    if rule.secret_group and rule.secret_group <= (match.re.groups or 0):
        return match.group(rule.secret_group) or ""
    for group in match.groups():
        if group:
            return group
    return match.group(0)


def _rule_allows(rule: _Rule, secret: str, whole: str, line: str, path: str) -> bool:
    low = secret.lower()
    for allow in rule.allowlists:
        target = {"match": whole, "line": line}.get(allow["target"], secret)
        checks = []
        if allow["regexes"]:
            checks.append(any(p.search(target) for p in allow["regexes"]))
        if allow["paths"]:
            checks.append(any(p.search(path) for p in allow["paths"]))
        if allow["stopwords"]:
            checks.append(any(w in low for w in allow["stopwords"]))
        if checks and (all(checks) if allow["and"] else any(checks)):
            return True
    return False


def _accept(rule: _Rule, secret: str, whole: str, line: str, path: str) -> bool:
    if not secret:
        return False
    if rule.entropy and shannon_entropy(secret) <= rule.entropy:
        return False
    if rule.rule_id.startswith("generic") and not any(c.isdigit() for c in secret):
        return False  # gitleaks: generic rules need a digit in the secret
    low = secret.lower()
    if any(p.search(secret) for p in _GLOBAL_REGEXES) or any(w in low for w in _GLOBAL_STOPWORDS):
        return False
    if _rule_allows(rule, secret, whole, line, path):
        return False
    return not is_placeholder(secret)


def scan_secrets(path: str, content: str) -> list[SecretHit]:
    """gitleaks rules over one file's text. Returns at most MAX_HITS_PER_FILE hits, one per rule+line."""
    if not content or not isinstance(content, str) or is_allowlisted_path(path):
        return []
    text = content[:MAX_SCAN_BYTES]
    lowered = text.lower()
    candidates = [r for r in _RULES if (not r.keywords or any(k in lowered for k in r.keywords))
                  and (r.path is None or r.path.search(path))]
    if not candidates:
        return []
    hits: list[SecretHit] = []
    seen: set[tuple[str, int]] = set()
    lines = text.split("\n")

    def add(rule: _Rule, secret: str, line_no: int) -> None:
        key = (rule.rule_id, line_no)
        if key not in seen and len(hits) < MAX_HITS_PER_FILE:
            seen.add(key)
            hits.append(SecretHit(rule.rule_id, rule.description, line_no, secret, rule.severity))

    for rule in candidates:
        if rule.multiline:
            for match in rule.regex.finditer(text):
                secret = _secret_of(rule, match)
                line_no = text.count("\n", 0, match.start()) + 1
                if _accept(rule, secret, match.group(0), lines[line_no - 1], path):
                    add(rule, secret, line_no)
            continue
        for idx, line in enumerate(lines, start=1):
            if len(line) > MAX_LINE:
                continue
            if rule.keywords:
                low = line.lower()
                if not any(k in low for k in rule.keywords):
                    continue
            for match in rule.regex.finditer(line):
                secret = _secret_of(rule, match)
                if _accept(rule, secret, match.group(0), line, path):
                    add(rule, secret, idx)
    # One finding per line: a specific rule beats generic-api-key on the same value.
    specific = {h.line for h in hits if not h.rule_id.startswith("generic")}
    hits = [h for h in hits if not (h.rule_id.startswith("generic") and h.line in specific)]
    hits.sort(key=lambda h: h.line)
    return hits


def redact_line(line: str, secret: str) -> str:
    return line.replace(secret, redact_value(secret)) if secret else line
