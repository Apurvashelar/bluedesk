"""Diff-based secure code review rules, applied only to ADDED lines of a PR diff.

Each rule has an id, severity, CWE and a one-line fix hint, and every finding
points at ``file:line`` on the head side of the diff (reviewdog style).

Attribution:
- Detection ideas for the code rules are inspired by the Semgrep community
  rules (https://github.com/semgrep/semgrep-rules). That repository is under the
  Semgrep Rules License v1.0, which is not OSI permissive, so no rule text is
  copied: the regexes here are our own, and each rule cites the upstream rule id
  it was inspired by in ``inspired``.
- The secret patterns marked ``gitleaks`` are ported from gitleaks
  config/gitleaks.toml (MIT License, https://github.com/gitleaks/gitleaks),
  keeping the gitleaks rule ids. The private-key rule only matches the header
  line because we scan one diff line at a time.

Pure functions, stdlib only.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
BLOCKING = frozenset({"critical", "high"})

JS_EXT = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"})
PY_EXT = frozenset({".py"})
LOCKFILES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock"})


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # critical | high | medium | low
    cwe: str
    title: str
    file: str
    line: int
    snippet: str
    fix: str
    source: str = ""

    @property
    def blocking(self) -> bool:
        return self.severity in BLOCKING

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file


@dataclass(frozen=True)
class AddedLine:
    file: str
    line: int
    text: str


@dataclass
class FileDiff:
    filename: str
    status: str
    added: list[AddedLine] = field(default_factory=list)
    context: list[str] = field(default_factory=list)  # added + unchanged lines, head side

    @property
    def text(self) -> str:
        return "\n".join(self.context)


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def parse_patch(filename: str, patch: str | None, status: str = "modified") -> FileDiff:
    """Walk a unified-diff ``patch`` and keep head-side line numbers for added lines."""
    diff = FileDiff(filename, status or "modified")
    line_no = 1
    for raw in (patch or "").splitlines():
        m = _HUNK.match(raw)
        if m:
            line_no = int(m.group(1))
            continue
        if raw.startswith("\\"):  # "\ No newline at end of file"
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            diff.added.append(AddedLine(filename, line_no, raw[1:]))
            diff.context.append(raw[1:])
            line_no += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            continue
        else:
            diff.context.append(raw[1:] if raw.startswith(" ") else raw)
            line_no += 1
    return diff


def parse_files(files: Iterable[dict]) -> list[FileDiff]:
    return [parse_patch(f.get("filename", ""), f.get("patch"), f.get("status", "modified")) for f in files or []]


# --- rules -----------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    cwe: str
    title: str
    fix: str
    langs: frozenset  # extensions; empty = any non-lockfile
    pattern: re.Pattern
    inspired: str = ""
    unless: re.Pattern | None = None  # line-level exclusion
    needs: re.Pattern | None = None  # must also appear on the same line
    needs_in_file: re.Pattern | None = None  # must also appear somewhere in the file's diff
    boost: re.Pattern | None = None  # raises severity to high when present on the line
    redact: bool = False
    check: Callable[[str], bool] | None = None  # extra custom predicate


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


_I = re.IGNORECASE
_USER_JS = r"req(?:uest)?\.(?:params|query|body|headers|cookies)"
_USER_PY = r"request\.(?:args|form|values|json|GET|POST|data|files|cookies|headers)|request\.get_json\("
_TOKENISH = _r(r"token|secret|passw|session|nonce|otp|salt|api[_-]?key|reset|csrf|uuid|invite", _I)

_SQL_KW = _r(r"\b(?:select\s[\s\S]*?\bfrom|insert\s+into|update\s+[\w.`\"]+\s+set|delete\s+from)\b", _I)
_SQL_DYN = _r(r"""(?:["'`]\s*\+\s*[\w$(]|[\w$)\]]\s*\+\s*["'`]|\$\{|["']\s*%\s*\(?[\w$]|\.format\s*\(|(?<![\w])f["'])""")


def _sql_check(line: str) -> bool:
    return bool(_SQL_KW.search(line) and _SQL_DYN.search(line))


_PLACEHOLDER = _r(r"x{4,}|\*{3,}|your[_-]|example|changeme|placeholder|dummy|sample|<[^>]+>|\$\{|process\.env|os\.environ|getenv|redacted|test", _I)


CODE_RULES: tuple[Rule, ...] = (
    # --- injection / code execution
    Rule("js-eval-injection", "high", "CWE-95", "eval() or new Function() on a dynamic string",
         "Remove eval/new Function; parse data with JSON.parse or use a lookup table.",
         JS_EXT, _r(r"(?<![\w.$])eval\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))|new\s+Function\s*\("),
         "javascript.browser.security.eval-detected"),
    Rule("js-vm-runincontext", "high", "CWE-94", "vm.runIn*Context runs a dynamic script",
         "Node's vm is not a sandbox; do not run untrusted code with it.",
         JS_EXT, _r(r"\bvm\.(?:runInContext|runInNewContext|runInThisContext|compileFunction)\s*\(|new\s+vm\.Script\s*\("),
         "javascript.aws-lambda.security.vm-runincontext-injection"),
    Rule("js-child-process-exec-concat", "high", "CWE-78", "child_process exec with a concatenated command",
         "Use execFile/spawn with an argument array and no shell.",
         JS_EXT, _r(r"(?:(?<![\w.$])|\b(?:child_process|childProcess|cp|proc)\.)(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|[A-Za-z_$][\w.$]*\s*\+)"),
         "javascript.lang.security.detect-child-process"),
    Rule("js-spawn-shell-true", "medium", "CWE-78", "spawn/execFile with shell: true",
         "Drop shell: true and pass arguments as an array.",
         JS_EXT, _r(r"\bshell\s*:\s*true\b"), "javascript.lang.security.audit.spawn-shell-true"),
    Rule("py-subprocess-shell-true", "high", "CWE-78", "subprocess called with shell=True",
         "Pass an argument list with shell=False (the default).",
         PY_EXT, _r(r"\bshell\s*=\s*True\b"), "python.lang.security.audit.subprocess-shell-true"),
    Rule("py-os-system-dynamic", "high", "CWE-78", "os.system/os.popen with a dynamic command",
         "Use subprocess.run([...]) with an argument list.",
         PY_EXT, _r(r"\bos\.(?:system|popen)\s*\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.format)|[A-Za-z_])"),
         "python.lang.security.audit.dangerous-system-call-audit"),
    Rule("py-eval-exec", "high", "CWE-95", "eval()/exec() on a dynamic value",
         "Use ast.literal_eval or json.loads for data; never exec input.",
         PY_EXT, _r(r"(?<![\w.])(?:eval|exec)\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))"),
         "python.lang.security.audit.eval-detected"),
    Rule("sql-string-concat", "high", "CWE-89", "SQL built with string concatenation or formatting",
         "Use parameterised queries (placeholders plus a params tuple/array).",
         JS_EXT | PY_EXT | frozenset({".java", ".go", ".rb", ".php", ".cs"}), _r(r"."),
         "python.lang.security.audit.formatted-sql-query / javascript.express.security.injection.tainted-sql-string",
         check=_sql_check),
    # --- TLS / crypto
    Rule("js-tls-reject-unauthorized", "high", "CWE-295", "TLS certificate verification disabled",
         "Keep rejectUnauthorized true; add the CA with the ca option instead.",
         JS_EXT | frozenset({".env", ".yml", ".yaml", ".sh"}),
         _r(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0"),
         "problem-based-packs.insecure-transport.js-node.bypass-tls-verification"),
    Rule("py-tls-verify-false", "high", "CWE-295", "TLS certificate verification disabled",
         "Remove verify=False; pass a CA bundle path if you need a private CA.",
         PY_EXT, _r(r"\bverify\s*=\s*False\b|_create_unverified_context\s*\(|\bCERT_NONE\b"),
         "python.requests.security.disabled-cert-validation"),
    Rule("weak-hash-md5-sha1", "medium", "CWE-327", "MD5/SHA-1 used (high if it hashes passwords)",
         "Use bcrypt/scrypt/argon2 for passwords and SHA-256+ elsewhere.",
         JS_EXT | PY_EXT, _r(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]|hashlib\.(?:md5|sha1)\s*\(|hashlib\.new\s*\(\s*['\"](?:md5|sha1)['\"]", _I),
         "javascript.lang.security.audit.md5-used-as-password / python.lang.security.insecure-hash-algorithms-md5",
         boost=_r(r"passw|pwd", _I)),
    Rule("insecure-random-token", "medium", "CWE-338", "Non-cryptographic random used for a secret value",
         "Use crypto.randomBytes / crypto.randomUUID (Node) or secrets.token_urlsafe (Python).",
         JS_EXT | PY_EXT, _r(r"Math\.random\s*\(|\brandom\.(?:random|randint|choice|choices|getrandbits|randrange)\s*\("),
         "own rule (CWE-338); no Semgrep JS rule cited", needs=_TOKENISH),
    # --- deserialization
    Rule("js-node-serialize", "critical", "CWE-502", "node-serialize unserialize() executes code",
         "Drop node-serialize; use JSON.parse with schema validation.",
         JS_EXT, _r(r"require\s*\(\s*['\"](?:node-serialize|serialize-to-js)['\"]\s*\)|from\s+['\"]node-serialize['\"]|\bunserialize\s*\("),
         "own rule for node-serialize RCE (CVE-2017-5941)"),
    Rule("py-pickle-load", "high", "CWE-502", "pickle/dill/marshal load of possibly untrusted data",
         "Use json or a signed format; never unpickle data you did not write.",
         PY_EXT, _r(r"\b(?:pickle|cPickle|_pickle|dill|marshal|jsonpickle)\.(?:loads?|Unpickler|decode)\s*\("),
         "python.lang.security.deserialization.pickle"),
    Rule("py-yaml-unsafe-load", "high", "CWE-502", "yaml.load without SafeLoader",
         "Use yaml.safe_load (or Loader=yaml.SafeLoader).",
         PY_EXT, _r(r"\byaml\.(?:load|load_all|unsafe_load|full_load)\s*\("),
         "python.lang.security.deserialization.avoid-pyyaml-load",
         unless=_r(r"SafeLoader|CSafeLoader|safe_load")),
    # --- path traversal / SSRF
    Rule("js-path-traversal", "high", "CWE-22", "File path built from request input",
         "Resolve against a fixed root and reject paths that escape it (path.relative check).",
         JS_EXT, _r(r"(?:path\.(?:join|resolve)|sendFile|createReadStream|readFile(?:Sync)?|writeFile(?:Sync)?|unlink(?:Sync)?)\s*\([^\n]*" + _USER_JS),
         "javascript.lang.security.audit.path-traversal.path-join-resolve-traversal"),
    Rule("py-path-traversal", "high", "CWE-22", "File path built from request input",
         "Use werkzeug.utils.safe_join / send_from_directory with a fixed root.",
         PY_EXT, _r(r"(?:\bopen|send_file|os\.path\.join|Path)\s*\([^\n]*(?:" + _USER_PY + ")"),
         "python.flask.security.injection.path-traversal-open"),
    Rule("js-ssrf-user-url", "high", "CWE-918", "Outbound request to a user-controlled URL",
         "Allow-list hosts and block private/link-local ranges before fetching.",
         JS_EXT, _r(r"(?:\bfetch|\baxios(?:\.(?:get|post|put|delete|request|head))?|\bgot|\bneedle|https?\.(?:get|request)|\brequest(?:\.(?:get|post))?)\s*\(\s*[^\n]*" + _USER_JS),
         "javascript.express.security.audit.express-ssrf"),
    Rule("py-ssrf-user-url", "high", "CWE-918", "Outbound request to a user-controlled URL",
         "Allow-list hosts and block private/link-local ranges before fetching.",
         PY_EXT, _r(r"(?:requests|httpx|session)\.(?:get|post|put|delete|head|request)\s*\([^\n]*(?:" + _USER_PY + r")|urlopen\s*\([^\n]*(?:" + _USER_PY + ")"),
         "python.flask.security.injection.ssrf-requests"),
    # --- web / auth
    Rule("cors-wildcard-credentials", "high", "CWE-942", "CORS allows any origin together with credentials",
         "Use an explicit origin allow-list when credentials are enabled.",
         JS_EXT | PY_EXT,
         _r(r"""origin\s*:\s*(?:['"]\*['"]|true)|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*|allow_origins\s*=\s*\[\s*['"]\*['"]|origins\s*=\s*['"]\*['"]""", _I),
         "javascript.express.security.cors-misconfiguration / python.fastapi.security.wildcard-cors",
         needs_in_file=_r(r"credentials\s*:\s*true|Allow-Credentials['\"]?\s*[,:]\s*['\"]?true|allow_credentials\s*=\s*True|supports_credentials\s*=\s*True", _I)),
    Rule("jwt-none-or-unverified", "high", "CWE-347", "JWT accepts alg none or skips signature verification",
         "Pin algorithms (e.g. ['HS256'/'RS256']) and always verify the signature.",
         JS_EXT | PY_EXT,
         _r(r"""algorithms?['"]?\s*[:=]\s*\[?[^\]\n]*['"]none['"]|verify_signature['"]?\s*:\s*False|\bjwt\.decode\s*\([^\n]*verify\s*=\s*False|\bjwt\.decode\s*\(\s*[\w.]+\s*\)\s*;?\s*$""", _I),
         "javascript.jose.security.jwt-none-alg / python.jwt.security.unverified-jwt-decode / javascript.jsonwebtoken.security.audit.jwt-decode-without-verify"),
    Rule("xss-inner-html", "medium", "CWE-79", "Raw HTML sink (innerHTML / dangerouslySetInnerHTML)",
         "Render text with textContent/JSX, or sanitise with DOMPurify first.",
         JS_EXT | frozenset({".html"}),
         _r(r"\.(?:inner|outer)HTML\s*\+?=(?!=)|dangerouslySetInnerHTML|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\("),
         "javascript.browser.security.insecure-document-method / typescript.react.security.audit.react-dangerouslysetinnerhtml",
         unless=_r(r"DOMPurify\.sanitize|sanitize(?:Html)?\(")),
    Rule("py-flask-debug", "medium", "CWE-489", "Flask debug mode enabled",
         "Read debug from config/env and keep it off in production.",
         PY_EXT, _r(r"\.run\s*\([^\n]*debug\s*=\s*True"), "python.flask.security.audit.debug-enabled"),
)

# Secrets: any file except lockfiles. Regexes from gitleaks (MIT) unless noted.
SECRET_RULES: tuple[Rule, ...] = (
    Rule("aws-access-token", "critical", "CWE-798", "AWS access key ID in the diff",
         "Revoke the key in IAM, then load it from a secret manager or env var.",
         frozenset(), _r(r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b"), "gitleaks aws-access-token (MIT)", redact=True),
    Rule("github-pat", "critical", "CWE-798", "GitHub personal access token in the diff",
         "Revoke the token on GitHub and use a repository/Actions secret.",
         frozenset(), _r(r"ghp_[0-9a-zA-Z]{36}|github_pat_\w{82}"), "gitleaks github-pat / github-fine-grained-pat (MIT)", redact=True),
    Rule("github-oauth", "critical", "CWE-798", "GitHub OAuth token in the diff",
         "Revoke the token on GitHub and use a secret store.",
         frozenset(), _r(r"gho_[0-9a-zA-Z]{36}"), "gitleaks github-oauth (MIT)", redact=True),
    Rule("github-app-token", "critical", "CWE-798", "GitHub App token in the diff",
         "Revoke the token on GitHub and use a secret store.",
         frozenset(), _r(r"(?:ghu|ghs)_[0-9a-zA-Z]{36}"), "gitleaks github-app-token (MIT)", redact=True),
    Rule("private-key", "critical", "CWE-321", "Private key committed",
         "Remove the key, rotate it, and purge it from git history.",
         frozenset(), _r(r"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----"), "gitleaks private-key header (MIT, adapted to one line)", redact=True),
    Rule("slack-bot-token", "critical", "CWE-798", "Slack bot token in the diff",
         "Revoke it in the Slack app settings and load it from env.",
         frozenset(), _r(r"xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*"), "gitleaks slack-bot-token (MIT)", redact=True),
    Rule("slack-user-token", "critical", "CWE-798", "Slack user token in the diff",
         "Revoke it in Slack and load it from env.",
         frozenset(), _r(r"xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}"), "gitleaks slack-user-token (MIT)", redact=True),
    Rule("generic-api-key", "high", "CWE-798", "Hardcoded credential assigned to a key/secret/password variable",
         "Move it to an env var or secret manager and rotate the value.",
         frozenset(),
         _r(r"""(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|secret|password|passwd)\b['"]?\s*[:=]\s*['"]([^'"\s]{12,})['"]"""),
         "own pattern after gitleaks generic-api-key (MIT) and semgrep detected-generic-api-key", redact=True),
)

ALL_CODE_RULES = CODE_RULES + SECRET_RULES


def _redact(text: str, pattern: re.Pattern) -> str:
    def sub(m: re.Match) -> str:
        s = m.group(m.lastindex or 0) if m.lastindex else m.group(0)
        masked = s[:4] + "****" if len(s) > 4 else "****"
        return m.group(0).replace(s, masked)

    return pattern.sub(sub, text)


def _snippet(text: str, rule: Rule) -> str:
    s = _redact(text, rule.pattern) if rule.redact else text
    s = s.strip()
    return s[:140] + ("..." if len(s) > 140 else "")


def _applies(rule: Rule, filename: str) -> bool:
    base = posixpath.basename(filename)
    if base in LOCKFILES:
        return False
    if not rule.langs:
        return True
    ext = posixpath.splitext(base)[1].lower()
    return ext in rule.langs or (base.startswith(".env") and ".env" in rule.langs)


def _is_comment(text: str) -> bool:
    t = text.lstrip()
    return t.startswith(("//", "#", "/*", "* ", "<!--"))


def scan_code(diffs: Iterable[FileDiff]) -> list[Finding]:
    """Apply CODE_RULES + SECRET_RULES to added lines only."""
    out: list[Finding] = []
    for diff in diffs:
        rules = [r for r in ALL_CODE_RULES if _applies(r, diff.filename)]
        if not rules:
            continue
        file_text = diff.text
        for added in diff.added:
            text = added.text
            if len(text) > 2000:
                continue
            for rule in rules:
                if rule.langs and _is_comment(text):
                    continue  # code rules skip comments; secrets still count
                if not rule.pattern.search(text):
                    continue
                if rule.check and not rule.check(text):
                    continue
                if rule.unless and rule.unless.search(text):
                    continue
                if rule.needs and not rule.needs.search(text):
                    continue
                if rule.needs_in_file and not rule.needs_in_file.search(file_text):
                    continue
                if rule.id == "generic-api-key":
                    m = rule.pattern.search(text)
                    if m and _PLACEHOLDER.search(m.group(1)):
                        continue
                severity = rule.severity
                if rule.boost and rule.boost.search(text):
                    severity = "high"
                out.append(Finding(rule.id, severity, rule.cwe, rule.title, diff.filename, added.line,
                                   _snippet(text, rule), rule.fix, rule.inspired))
    return out


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line, f.rule_id))
