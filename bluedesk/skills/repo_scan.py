"""Read-only GitHub repo scanner for fake "coding test" lures (Contagious Interview, DEV#POPPER).

The repo is fetched as a tarball into memory. Nothing is cloned, written to disk, installed, or executed.
Rules are ports of public detection logic, credited per rule:
  - DataDog GuardDog npm/pypi source heuristics (npm-install-script, npm-obfuscation, npm-exec-base64,
    npm-silent-process-execution, npm-serialize-environment, npm-exfiltrate-sensitive-data, shady-links,
    code-execution, download-executable)
  - Socket.dev alert categories (obfuscated code, high-entropy strings, minified code, git/http deps, typosquat)
  - Published YARA strings for BeaverTail / InvisibleFerret / OtterCookie (Unit 42, eSentire, Silent Push)
  - gitleaks secret rules: the full default config (MIT, https://github.com/gitleaks/gitleaks), see vuln_secrets.py
  - GuardDog npm source and metadata heuristics (Apache-2.0, https://github.com/DataDog/guarddog), see vuln_guarddog.py
  - VS Code tasks.json runOn:folderOpen autorun (bluedesk.logic.scan_repo_source)
"""

from __future__ import annotations

import base64
import io
import json
import math
import os
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from bluedesk.logic import scan_repo_source
from bluedesk.skills import vuln_guarddog, vuln_secrets
from bluedesk.skills.supply_chain import audit_package_json

MAX_DOWNLOAD = 40 * 1024 * 1024
MAX_FILES = 4000
MAX_FILE_BYTES = 1024 * 1024
MAX_MEMBERS = 20000
FETCH_TIMEOUT = 20
_SKIP_DIRS = frozenset({"node_modules", ".git", "dist", "bower_components", ".next", "coverage", "__pycache__"})
_BINARY_EXT = frozenset(
    ".woff .woff2 .ttf .otf .eot .png .jpg .jpeg .gif .ico .bmp .webp .mp3 .mp4 .wav .pdf .zip .gz .tgz".split()
)
_CODE_EXT = frozenset(".js .cjs .mjs .jsx .ts .tsx .py .sh .bash .ps1 .bat .cmd .php .rb .vue .svelte".split())
_LOCKFILES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock"})
_NOISY_DIRS = ("dist/", "build/", "vendor/", "public/", "static/", "out/", "lib/vendor/")
_SEV_WEIGHT = {"critical": 35, "high": 15, "medium": 6, "low": 2}
_SEV_ORDER = ("critical", "high", "medium", "low")


class RepoFetchError(Exception):
    """Friendly, user-facing fetch failure."""


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    mitre: str
    source: str
    description: str = ""
    category: str = "malware"  # malware | supply-chain | secret
    cwe: str = ""


@dataclass
class RepoScanReport:
    target: str
    verdict: str = "CLEAN"
    score: int = 0
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    packages: list[dict] = field(default_factory=list)
    error: str = ""
    appsec: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- repo reference

_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO = r"[A-Za-z0-9._-]{1,100}"
_URL_RE = re.compile(
    rf"(?:https?://)?(?:www\.)?github\.com[/:]({_OWNER})/({_REPO}?)(?:\.git)?(?:/(?:tree|blob|commit)/([^\s?#]+))?(?=[/\s?#]|$)",
    re.IGNORECASE,
)
_SSH_RE = re.compile(rf"git@github\.com:({_OWNER})/({_REPO}?)(?:\.git)?(?=\s|$)", re.IGNORECASE)
_BARE_RE = re.compile(rf"^({_OWNER})/({_REPO})$")
_BARE_STOP = frozenset({"and/or", "n/a", "w/o", "i/o", "tcp/ip", "on/off", "yes/no", "either/or"})


def _clean_repo(name: str) -> str:
    name = name[:-4] if name.lower().endswith(".git") else name
    return name.rstrip(".,;:)")


def parse_repo_ref(text: str) -> tuple[str, str, str] | None:
    """(owner, repo, ref) from a GitHub URL, git@ SSH URL, or a bare owner/repo. ref is '' for default branch."""
    if not isinstance(text, str) or not text.strip():
        return None
    text = text.strip()
    for regex in (_SSH_RE, _URL_RE):
        match = regex.search(text)
        if match:
            owner, repo = match.group(1), _clean_repo(match.group(2))
            ref = ""
            if regex is _URL_RE and match.group(3):
                ref = match.group(3).rstrip(".,;:)/")
                # blob/<ref>/<path>: keep only the ref.
                if "/blob/" in match.group(0).lower():
                    ref = ref.split("/")[0]
            if repo and repo not in (".", ".."):
                return owner, repo, ref
    for token in text.split():
        token = token.strip("`'\"<>()[],;")
        token = _clean_repo(token)
        if token.lower() in _BARE_STOP:
            continue
        match = _BARE_RE.match(token)
        if match and match.group(2) not in (".", ".."):
            return match.group(1), match.group(2), ""
    return None


# --------------------------------------------------------------------------- fetch

def _open(request: urllib.request.Request, timeout: float):
    """Single network seam; tests patch this."""
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 - fixed api.github.com host


def _safe_member_path(name: str) -> str:
    """Path without the tarball's top dir, or '' when unsafe (absolute, .., empty)."""
    name = name.replace("\\", "/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return ""
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if len(parts) < 2 or any(p == ".." for p in parts):
        return ""
    return "/".join(parts[1:])


def _decode_text(raw: bytes) -> str | None:
    if b"\x00" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _skip_path(path: str) -> bool:
    parts = path.split("/")
    return any(p in _SKIP_DIRS for p in parts[:-1])


def files_from_tarball(data: bytes) -> dict[str, str]:
    """Text files from a GitHub tarball, in memory. Skips links, unsafe paths, binaries, big files."""
    files: dict[str, str] = {}
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise RepoFetchError(f"GitHub returned something that is not a readable tarball ({exc.__class__.__name__}).") from exc
    seen = 0
    with archive:
        while True:
            try:
                member = archive.next()
            except (tarfile.TarError, OSError, EOFError):
                break
            if member is None:
                break
            seen += 1
            if seen > MAX_MEMBERS or len(files) >= MAX_FILES:
                break
            if not member.isfile() or member.issym() or member.islnk():
                continue
            path = _safe_member_path(member.name)
            if not path or _skip_path(path) or member.size > MAX_FILE_BYTES:
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            text = _decode_text(handle.read(MAX_FILE_BYTES + 1)[:MAX_FILE_BYTES])
            if text is not None:
                files[path] = text
    return files


def fetch_repo_files(owner: str, repo: str, ref: str = "") -> dict[str, str]:
    """Download the repo tarball into memory and return its text files.

    Public repos come from codeload.github.com, which is not subject to the REST API's 60-per-hour
    unauthenticated limit (shared hosting IPs exhaust that fast). With GITHUB_TOKEN set, the REST
    tarball endpoint is tried first (it also reaches private repos), and codeload is the fallback.
    """
    owner_q = urllib.parse.quote(owner, safe="")
    repo_q = urllib.parse.quote(repo, safe="")
    ref_q = urllib.parse.quote(ref, safe="/") if ref else ""
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    attempts: list[urllib.request.Request] = []
    if token:
        api = urllib.request.Request(
            f"https://api.github.com/repos/{owner_q}/{repo_q}/tarball" + (f"/{ref_q}" if ref_q else ""),
            headers={"Accept": "application/vnd.github+json", "User-Agent": "bluedesk-vuln-agent"},
        )
        # Unredirected: the token is not forwarded to codeload.github.com on the 302.
        api.add_unredirected_header("Authorization", f"Bearer {token}")
        attempts.append(api)
    attempts.append(
        urllib.request.Request(
            f"https://codeload.github.com/{owner_q}/{repo_q}/tar.gz/{ref_q or 'HEAD'}",
            headers={"User-Agent": "bluedesk-vuln-agent"},
        )
    )
    where = f"{owner}/{repo}" + (f"@{ref}" if ref else "")
    last: RepoFetchError | None = None
    for index, request in enumerate(attempts):
        try:
            with _open(request, FETCH_TIMEOUT) as response:
                chunks, total = [], 0
                while True:
                    chunk = response.read(1 << 16)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_DOWNLOAD:
                        raise RepoFetchError(f"{where} is larger than {MAX_DOWNLOAD // (1024 * 1024)} MB; not scanned.")
                    chunks.append(chunk)
            return files_from_tarball(b"".join(chunks))
        except RepoFetchError:
            raise
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                last = RepoFetchError(f"{where} was not found (deleted, renamed, private, or a bad branch).")
            elif exc.code in (403, 429):
                last = RepoFetchError("GitHub rate limit or access denied. Try again in a minute.")
            else:
                last = RepoFetchError(f"GitHub returned HTTP {exc.code} for {where}.")
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last = RepoFetchError(f"Could not reach GitHub to download {where} ({exc.__class__.__name__}).")
        if index == len(attempts) - 1:
            break
    raise last or RepoFetchError(f"Could not download {where}.")


# --------------------------------------------------------------------------- helpers

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


_URL_IN_TEXT = re.compile(r"https?://[^\s'\"`<>)]+", re.IGNORECASE)


def defang(text: str) -> str:
    def one(match: re.Match) -> str:
        url = match.group(0)
        scheme, _, rest = url.partition("://")
        host, slash, path = rest.partition("/")
        return ("hxxps" if scheme.lower() == "https" else "hxxp") + "://" + host.replace(".", "[.]") + slash + path

    return _URL_IN_TEXT.sub(one, text)


_SECRET_PATTERNS = (
    re.compile(r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b"),
    re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b"),
    re.compile(r"\b(github_pat_[0-9A-Za-z_]{60,})\b"),
    re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
    re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
    re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    re.compile(r"(hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,})"),
)


def redact(text: str) -> str:
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group(1)[:6] + "***" + m.group(1)[-2:], text)
    text = re.sub(r"(aws_secret_access_key\W{0,4}\s*[=:]\s*['\"]?)[A-Za-z0-9/+=]{12,}", r"\1***", text, flags=re.I)
    return text


def make_snippet(line: str, limit: int = 120) -> str:
    text = re.sub(r"\s{8,}", " [...whitespace...] ", line.strip())
    text = re.sub(r"\s+", " ", text) if len(text) > limit else text
    text = defang(redact(text))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _line_no(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _find_line(content: str, *tokens: str) -> int:
    lowered = content.lower()
    for token in tokens:
        idx = lowered.find(token.lower())
        if idx >= 0:
            return _line_no(content, idx)
    return 1


def _hex_decode(text: str) -> str:
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)


def _b64_url(blob: str) -> str:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        out = raw.decode("ascii")
    except Exception:  # noqa: BLE001
        return ""
    return out if out.startswith(("http://", "https://")) and " " not in out else ""


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    return "." + name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _is_env_file(path: str) -> bool:
    name = _basename(path).lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _is_code(path: str) -> bool:
    return _ext(path) in _CODE_EXT or _is_env_file(path)


def _noisy(path: str) -> bool:
    lowered = path.lower()
    return (
        _basename(lowered) in _LOCKFILES
        or lowered.endswith((".min.js", ".map", ".bundle.js"))
        or any(lowered.startswith(d) or f"/{d}" in lowered for d in _NOISY_DIRS)
    )


# --------------------------------------------------------------------------- line rules

@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    description: str
    mitre: str
    source: str
    pattern: re.Pattern
    scope: str = "code"  # code | env | any
    category: str = "malware"


_LINE_RULES: tuple[Rule, ...] = (
    Rule(
        "remote-code-loader",
        "critical",
        "Remote code loader: HTTP response body is executed",
        "Code is downloaded and passed straight to eval / new Function (BeaverTail first-stage loader).",
        "T1059.007, T1105",
        "YARA BeaverTail loader / GuardDog code-execution",
        re.compile(
            r"\.then\s*\(\s*(?:async\s*)?\(?\s*\w*\s*\)?\s*=>\s*\{?\s*(?:eval|new\s+Function|Function)\s*\("
            r"|(?:\beval|new\s+Function|\bFunction)\s*\([^;\n]{0,80}\b(?:res|resp|response|r|data)\.data\b"
            r"|new\s+Function\s*\(\s*['\"]require['\"]"
            r"|Function\.constructor\s*\)?\s*\(\s*['\"]require['\"]",
        ),
    ),
    Rule(
        "function-constructor",
        "high",
        "Function.constructor / indirect eval",
        "Function.constructor or (0,eval) is a classic way to run hidden strings as code.",
        "T1059.007, T1027",
        "GuardDog code-execution / YARA OtterCookie",
        re.compile(r"Function\s*\.\s*constructor|\[\s*['\"]constructor['\"]\s*\]\s*\(|\(\s*0\s*,\s*eval\s*\)"),
    ),
    Rule(
        "npm-exec-base64",
        "high",
        "Executes base64-decoded code",
        "eval / new Function / exec runs a base64 (atob, Buffer.from, b64decode) string.",
        "T1027, T1059.007",
        "GuardDog npm-exec-base64",
        re.compile(
            r"(?:\beval|\bFunction|\bexec)\s*\([^\n]{0,120}(?:atob\s*\(|Buffer\.from\s*\([^\n]{0,80}base64|b64decode\s*\(|zlib\.decompress)",
        ),
    ),
    Rule(
        "decode-env-url",
        "high",
        "Endpoint decoded from an env var at runtime",
        "A URL is hidden in base64 in an environment variable and decoded with atob/Buffer.from (Contagious Interview C2 pattern).",
        "T1027, T1071.001",
        "Socket.dev obfuscated-code / Contagious Interview IOC",
        re.compile(r"atob\s*\(\s*process\.env\.|Buffer\.from\s*\(\s*process\.env\.\w+\s*,\s*['\"]base64", re.I),
    ),
    Rule(
        "npm-serialize-environment",
        "high",
        "Serializes the whole environment (secret exfiltration)",
        "process.env is serialized or spread into a request body, which sends every secret on the machine.",
        "T1552.001, T1041",
        "GuardDog npm-serialize-environment",
        re.compile(r"JSON\.stringify\s*\(\s*process\.env\b|\{\s*\.\.\.process\.env\s*\}|json\.dumps\s*\(\s*(?:dict\()?os\.environ", re.I),
    ),
    Rule(
        "npm-exfiltrate-sensitive-data",
        "high",
        "Reads browser profiles, wallets, or credential stores",
        "References to Chrome Login Data, crypto-wallet extension IDs, SSH/AWS dirs, or keychains (BeaverTail stealer).",
        "T1555.003, T1552.001",
        "GuardDog npm-exfiltrate-sensitive-data / YARA BeaverTail",
        re.compile(
            r"Login Data|Local Extension Settings|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa"
            r"|ejbalbakoplchlghecdalmeeeajnimhm|hnfanknocfeofbddgcijnmhnfnkdnaad|fhbohimaelbohpjbbldcngcnapndodjp"
            r"|solana/id\.json|exodus\.wallet|login\.keychain|(?:homedir\(\)|~)[^\n]{0,40}\.(?:ssh|aws)/",
        ),
    ),
    Rule(
        "npm-silent-process-execution",
        "high",
        "Spawns a detached, silent child process",
        "A child process is started detached with stdio ignored, so it keeps running unseen.",
        "T1059, T1564",
        "GuardDog npm-silent-process-execution",
        re.compile(r"detached\s*:\s*true[^\n]{0,120}stdio\s*:\s*['\"]ignore|stdio\s*:\s*['\"]ignore['\"][^\n]{0,120}detached\s*:\s*true|windowsHide\s*:\s*true[^\n]{0,80}detached"),
    ),
    Rule(
        "child-process-exec",
        "medium",
        "child_process exec in application code",
        "Shell execution from app code; in a coding-test repo this is rarely needed.",
        "T1059",
        "GuardDog code-execution",
        re.compile(r"require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)\s*\.\s*(?:exec|execSync|spawn)\s*\(|\bexecSync\s*\(\s*['\"`](?:curl|wget|powershell|bash|sh )"),
    ),
    Rule(
        "download-executable",
        "high",
        "Downloads and runs a script or executable",
        "curl/wget output is piped to a shell or saved as a script/binary and made executable.",
        "T1105, T1059.004",
        "GuardDog download-executable",
        re.compile(r"(?:curl|wget)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|(?:curl|wget)\b[^\n]{0,200}(?:-o|-O)\s*\S+\.(?:exe|sh|py|ps1|bin)\b[^\n]{0,80}(?:chmod|&&\s*\.?/)"),
    ),
    Rule(
        "shady-links",
        "medium",
        "Link to a paste site, tunnel, or raw-IP server",
        "Payloads are commonly staged on paste sites, JSON bins, tunnels, or a raw IP and port (BeaverTail uses :1224).",
        "T1105, T1071.001",
        "GuardDog shady-links",
        re.compile(
            r"https?://(?:[\w.-]*\.)?(?:pastebin\.com|jsonkeeper\.com|api\.npoint\.io|jsonbin\.io|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com|"
            r"gist\.githubusercontent\.com|ipcheck\w*\.vercel\.app)"
            r"|https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}",
            re.I,
        ),
    ),
    Rule(
        "npm-obfuscation",
        "medium",
        "javascript-obfuscator signature",
        "Many _0x-style identifiers or the while(!![]) string-array rotator from javascript-obfuscator.",
        "T1027",
        "GuardDog npm-obfuscation",
        re.compile(r"(?:\b_0x[0-9a-f]{4,6}\b[^\n]{0,200}){5,}|while\s*\(\s*!!\s*\[\s*\]\s*\)", re.I),
    ),
    Rule(
        "hidden-whitespace-code",
        "high",
        "Code hidden past a wall of whitespace",
        "A line is padded with 150+ spaces so the code at its end is off-screen in an editor (common in DPRK lures).",
        "T1027, T1564",
        "Socket.dev obfuscated-code / Contagious Interview",
        re.compile(r"\S[ \t]{150,}\S"),
    ),
)

_SECRET_RULES: tuple[tuple[str, str, re.Pattern], ...] = (
    ("aws-access-token", "AWS access key ID", _SECRET_PATTERNS[0]),
    ("github-token", "GitHub token", re.compile(r"\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})\b")),
    ("slack-token", "Slack token", _SECRET_PATTERNS[3]),
    ("slack-webhook", "Slack webhook URL", _SECRET_PATTERNS[7]),
    ("npm-access-token", "npm access token", _SECRET_PATTERNS[4]),
    ("stripe-live-key", "Stripe live secret key", _SECRET_PATTERNS[5]),
    ("gcp-api-key", "Google API key", _SECRET_PATTERNS[6]),
    ("aws-secret-key", "AWS secret access key", re.compile(r"(?i)aws_?secret_?access_?key\W{0,4}\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}\b")),
    ("private-key", "Private key block", re.compile(r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----")),
)

_SECRET_RULE_IDS = frozenset(r[0] for r in _SECRET_RULES)

# BeaverTail / InvisibleFerret YARA strings (Unit 42, eSentire, Silent Push write-ups).
_IOC_DISTINCT = ("/pdown", ".npl", "p.zi", "p2.zip", "/.n2", ".n2/", "/clw", "/brow", "/mclip")
_IOC_ROUTES = ("/client/", "/keys", "/uploads", "/payload")
_JSON_STAGERS = ("jsonkeeper.com", "jsonsilo.com", "api.npoint.io", "npoint.io", "jsonbin.io", "pastebin.com", "gist.githubusercontent.com")
_STRING_LIT = re.compile(r"[\"'`]([A-Za-z0-9+/=_\-]{120,})[\"'`]")


# CWE for the built-in rules (gitleaks and GuardDog hits carry their own).
_CWE = {
    "remote-code-loader": "CWE-94", "function-constructor": "CWE-95", "decode-env-url": "CWE-506",
    "npm-serialize-environment": "CWE-526", "npm-exfiltrate-sensitive-data": "CWE-200",
    "npm-silent-process-execution": "CWE-78", "child-process-exec": "CWE-78", "download-executable": "CWE-494",
    "shady-links": "CWE-829", "hidden-whitespace-code": "CWE-506", "env-base64-url": "CWE-506",
    "hex-encoded-strings": "CWE-506", "high-entropy-string": "CWE-506", "minified-in-source": "CWE-506",
    "code-in-binary-file": "CWE-506", "require-binary-asset": "CWE-506", "beavertail-strings": "CWE-506",
    "vscode-folderopen-autorun": "CWE-829", "vscode-hidden-task": "CWE-829", "vscode-base64-url": "CWE-506",
    "npm-exec-base64": "CWE-95", "vscode-inline-node-fetch": "CWE-829", "vscode-allow-automatic-tasks": "CWE-829",
    "npm-install-script": "CWE-829", "known-malicious-dependency": "CWE-506", "vulnerable-dependency": "CWE-1395",
    "typosquat-dependency": "CWE-1357", "non-registry-dependency": "CWE-494", "lockfile-non-registry": "CWE-494",
}


class _Collector:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self._per_rule_file: dict[tuple[str, str], int] = {}
        self.where: set[tuple[str, str, int]] = set()  # (rule_id, path, line) already reported

    def add(self, rule_id, severity, title, path, line, snippet, mitre, source, description="", category="malware", cwe=""):
        self.where.add((rule_id, path, int(line)))
        key = (rule_id, path)
        count = self._per_rule_file.get(key, 0)
        self._per_rule_file[key] = count + 1
        if count >= 3:  # keep the report readable
            return
        if not cwe:
            cwe = "CWE-798" if category == "secret" else _CWE.get(rule_id, "")
        self.findings.append(
            Finding(rule_id, severity, title, path, int(line), make_snippet(snippet), mitre, source, description, category, cwe)
        )


def _scan_lines(path: str, content: str, out: _Collector) -> None:
    lines = content.splitlines()
    code = _is_code(path) and not path.lower().endswith(".json")
    noisy = _noisy(path)
    for idx, line in enumerate(lines, start=1):
        if len(line) > 20000:
            probe = line[:20000]
        else:
            probe = line
        if code:
            for rule in _LINE_RULES:
                if noisy and (rule.rule_id == "hidden-whitespace-code" or len(probe) > 500):
                    continue  # minified vendor bundles (e.g. charting_library) are not hand-written lures
                if rule.pattern.search(probe):
                    out.add(rule.rule_id, rule.severity, rule.title, path, idx, probe, rule.mitre, rule.source, rule.description)
        if _basename(path) not in _LOCKFILES:
            for rule_id, label, pattern in _SECRET_RULES:
                if pattern.search(probe):
                    out.add(
                        rule_id,
                        "high",
                        f"Hard-coded secret: {label}",
                        path,
                        idx,
                        probe,
                        "T1552.001",
                        f"gitleaks {rule_id}",
                        "A credential is committed to the repo. Revoke and rotate it.",
                        "secret",
                    )
        if _is_env_file(path):
            for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", probe):
                url = _b64_url(blob)
                if url:
                    host = (urllib.parse.urlparse(url).hostname or "").lower()
                    stager = any(host == h or host.endswith("." + h) for h in _JSON_STAGERS)
                    out.add(
                        "env-base64-url",
                        "critical" if stager else "high",
                        "Base64-encoded URL in a .env file"
                        + (f" pointing at payload host {host} (NVISO: Contagious Interview JSON stagers)" if stager else ""),
                        path,
                        idx,
                        f"{probe.split('=')[0].strip()}=<base64> decodes to {url}",
                        "T1027, T1071.001",
                        "YARA BeaverTail .env C2 / Socket.dev obfuscated-code",
                        "A config value is a base64 URL; DPRK lures hide the loader endpoint this way.",
                    )
        if code and not noisy:
            hexes = re.findall(r"\\x[0-9a-fA-F]{2}", probe)
            if len(hexes) >= 8:
                decoded = _hex_decode(probe)
                hit = [t for t in _IOC_DISTINCT + _IOC_ROUTES if t in decoded]
                out.add(
                    "hex-encoded-strings",
                    "high" if hit else "medium",
                    "Hex-escaped string literals" + (f" hiding {', '.join(hit[:4])}" if hit else ""),
                    path,
                    idx,
                    probe,
                    "T1027",
                    "GuardDog npm-obfuscation / YARA BeaverTail hex strings",
                    "Strings written as \\xNN escapes hide their meaning from a human reviewer.",
                )
            for literal in _STRING_LIT.findall(probe):
                if shannon_entropy(literal) >= 4.5:
                    out.add(
                        "high-entropy-string",
                        "medium",
                        f"High-entropy string ({len(literal)} chars, {shannon_entropy(literal):.1f} bits/char)",
                        path,
                        idx,
                        probe,
                        "T1027",
                        "Socket.dev high-entropy-strings",
                        "Long random-looking literal; often an encrypted or packed payload.",
                    )
                    break


def _scan_file_level(path: str, content: str, out: _Collector) -> None:
    lowered = path.lower()
    ext = _ext(path)
    # Minified single-line file in source (Socket.dev minified-code).
    if ext in (".js", ".cjs", ".mjs") and not _noisy(path):
        lines = content.splitlines()
        if lines and len(lines) <= 3 and max(len(x) for x in lines) > 3000:
            out.add(
                "minified-in-source",
                "medium",
                "Minified one-line file outside dist/",
                path,
                1,
                lines[0][:200],
                "T1027",
                "Socket.dev minified-code",
                "Hand-written source folders should not contain packed single-line JS.",
            )
    # JS/code hidden inside a file with a binary extension (e.g. a fake .woff2 font).
    if ext in _BINARY_EXT:
        if re.search(r"\brequire\s*\(|\beval\s*\(|new\s+Function|module\.exports|child_process|process\.env", content):
            out.add(
                "code-in-binary-file",
                "critical",
                f"JavaScript hidden in a {ext} file",
                path,
                _find_line(content, "require(", "eval(", "new Function", "child_process", "process.env", "module.exports"),
                content.strip().splitlines()[0] if content.strip() else "",
                "T1027.009, T1036.008",
                "Socket.dev obfuscated-file / YARA OtterCookie",
                "A font or image file is really JavaScript; it is loaded with require() to hide the payload.",
            )
    if _is_code(path):
        for match in re.finditer(r"require\s*\(\s*['\"][^'\"]+\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|ico)['\"]\s*\)", content, re.I):
            if lowered.endswith((".jsx", ".tsx")):
                break  # bundler asset imports are normal in React components
            out.add(
                "require-binary-asset",
                "high",
                "require() of a font/image file in Node code",
                path,
                _line_no(content, match.start()),
                match.group(0),
                "T1027.009",
                "Socket.dev obfuscated-file / Contagious Interview",
                "Node code require()s a binary asset; the asset is probably disguised JavaScript.",
            )
    # BeaverTail / InvisibleFerret campaign strings, raw or hex-decoded.
    if _is_code(path) and not _noisy(path):
        decoded = _hex_decode(content)
        distinct = [t for t in _IOC_DISTINCT if t in decoded]
        routes = [t for t in _IOC_ROUTES if t in decoded]
        if distinct and len(distinct) + len(routes) >= 2:
            first = distinct[0]
            line = _find_line(content, first)
            if first not in content:
                # token only appears hex-encoded: point at the first hex-heavy line
                line = next(
                    (i for i, x in enumerate(content.splitlines(), 1) if first in _hex_decode(x)),
                    1,
                )
            out.add(
                "beavertail-strings",
                "critical",
                "BeaverTail / InvisibleFerret campaign strings",
                path,
                line,
                f"{', '.join(distinct + routes)}",
                "T1105, T1041",
                "YARA BeaverTail / InvisibleFerret (Unit 42, eSentire)",
                "Strings from the DPRK Contagious Interview stealer and its Python backdoor downloader.",
            )


def _scan_vscode(files: dict[str, str], out: _Collector) -> None:
    vs = {p: c for p, c in files.items() if "/.vscode/" in "/" + p.lower() and p.lower().endswith(".json")}
    if not vs:
        return
    verdict = scan_repo_source(vs)
    for hit in verdict.hits:
        content = vs.get(hit.file, "")
        rule = hit.rule
        if rule.startswith("runOn:folderOpen"):
            rid, sev, mitre, tok = "vscode-folderopen-autorun", "critical", "T1204.002, T1059", "folderOpen"
            title = "VS Code task auto-runs when the folder opens"
        elif rule.startswith("hidden task"):
            rid, sev, mitre, tok = "vscode-hidden-task", "high", "T1564", '"reveal"'
            title = "VS Code task is hidden from the user"
            if "never" not in content.lower():
                tok = '"hide"'
        elif rule.startswith("base64 blob"):
            rid, sev, mitre, tok = "vscode-base64-url", "high", "T1027, T1105", "base64"
            title = f"Task decodes a hidden URL: {defang(hit.decoded_url)}"
        elif rule.startswith("new Function"):
            rid, sev, mitre, tok = "npm-exec-base64", "high", "T1027, T1059.007", "new Function"
            title = "Task runs base64-decoded code"
        elif rule.startswith("node -e"):
            rid, sev, mitre, tok = "vscode-inline-node-fetch", "high", "T1059.007, T1105", '"-e"'
            title = "Task runs inline node -e with a network fetch"
        elif rule.startswith("known stager"):
            rid, sev, mitre, tok = "shady-links", "high", "T1105", "http"
            title = "Task references a known stager host"
        else:
            rid, sev, mitre, tok, title = "vscode-task", "medium", "T1204.002", "command", rule
        line = _find_line(content, tok)
        lines = content.splitlines()
        snippet = lines[line - 1] if 0 < line <= len(lines) else ""
        out.add(rid, sev, title, hit.file, line, snippet, mitre, "BlueDesk logic.scan_repo_source (VS Code autorun)", hit.why)
    for path, content in vs.items():
        if re.search(r"task\.allowAutomaticTasks\"\s*:\s*\"on\"", content):
            out.add(
                "vscode-allow-automatic-tasks",
                "high",
                "Workspace forces automatic tasks on",
                path,
                _find_line(content, "allowAutomaticTasks"),
                "task.allowAutomaticTasks: on",
                "T1204.002",
                "BlueDesk VS Code autorun",
                "The repo turns on automatic tasks so a folderOpen task runs without a prompt.",
            )


_INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_BENIGN_HOOK = re.compile(r"^(?:husky(?: install)?|patch-package|ngcc|tsc\b.*|npm run build|node-gyp rebuild|lerna bootstrap|is-ci \|\| husky.*)$", re.I)
_HOOK_DANGER = re.compile(r"https?://|curl|wget|node\s+-e|--eval|base64|\|\s*(?:ba)?sh\b|powershell|eval|child_process", re.I)


def _scan_package_json(path: str, content: str, out: _Collector, online: bool) -> list[dict]:
    try:
        pkg = json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(pkg, dict):
        return []
    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    for hook in _INSTALL_HOOKS:
        command = scripts.get(hook)
        if not isinstance(command, str) or _BENIGN_HOOK.match(command.strip()):
            continue
        danger = bool(_HOOK_DANGER.search(command))
        runs_file = bool(re.search(r"\bnode\s+\S+\.(?:c|m)?js\b", command))
        if not (danger or runs_file):
            continue
        out.add(
            "npm-install-script",
            "high" if danger else "medium",
            f"npm {hook} script " + ("reaches the network or executes code" if danger else "runs a local script"),
            path,
            _find_line(content, f'"{hook}"'),
            f'"{hook}": "{command}"',
            "T1195.002, T1059.007",
            "GuardDog npm-install-script",
            "Install hooks run automatically on npm install, before you read any code.",
            "supply-chain",
        )
    try:
        rows = audit_package_json(pkg, online=online)
    except Exception:  # noqa: BLE001 - never break the scan on audit trouble
        try:
            rows = audit_package_json(pkg, online=False)
        except Exception:  # noqa: BLE001
            rows = []
    for row in rows:
        row["file"] = path
        line = _find_line(content, f'"{row["name"]}"')
        if row.get("malicious"):
            out.add(
                "known-malicious-dependency",
                "critical",
                f"{row['name']}@{row['exact_version']} is a known-malicious release",
                path,
                line,
                f'"{row["name"]}": "{row["spec"]}"  ({", ".join(row["advisories"][:3])})',
                "T1195.002",
                "OSV / GitHub Advisory (MAL)",
                f"Fix: {row['fix'] or 'remove it'}.",
                "supply-chain",
            )
        elif row.get("advisories"):
            out.add(
                "vulnerable-dependency",
                "medium",
                f"{row['name']}@{row['exact_version']} has known vulnerabilities",
                path,
                line,
                f'"{row["name"]}": "{row["spec"]}"  ({", ".join(row["advisories"][:3])})',
                "T1195.002",
                "OSV querybatch",
                f"Fix: {row['fix']}.",
                "supply-chain",
            )
        for issue in row.get("issues", []):
            out.add(
                "typosquat-dependency" if "typosquat" in issue else "non-registry-dependency",
                "medium",
                f"{row['name']}: {issue}",
                path,
                line,
                f'"{row["name"]}": "{row["spec"]}"',
                "T1195.002",
                "Socket.dev " + ("typosquat" if "typosquat" in issue else "git/http dependency"),
                "Dependency does not come from a normal registry release.",
                "supply-chain",
            )
    return rows


_REGISTRY_HOSTS = ("registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "npm.pkg.github.com")


def _scan_lockfile(path: str, content: str, out: _Collector) -> None:
    for match in re.finditer(r"\"resolved\"\s*:\s*\"([^\"]+)\"|^\s*resolved\s+\"([^\"]+)\"", content, re.M):
        url = match.group(1) or match.group(2) or ""
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if url.startswith(("http://", "https://")) and host and not any(host == h or host.endswith("." + h) for h in _REGISTRY_HOSTS):
            out.add(
                "lockfile-non-registry",
                "medium",
                f"Lockfile resolves a package from {host}",
                path,
                _line_no(content, match.start()),
                match.group(0),
                "T1195.002",
                "Socket.dev http-dependency / lockfile-lint",
                "The lockfile pulls a tarball from a host other than the npm registry.",
                "supply-chain",
            )


# --------------------------------------------------------------------------- gitleaks + GuardDog

def _run_gitleaks(path: str, content: str, out: _Collector) -> int:
    """gitleaks default rules. Skips a line a built-in secret rule already reported. Returns raw hit count."""
    hits = vuln_secrets.scan_secrets(path, content)
    if not hits:
        return 0
    lines = content.split("\n")
    legacy = {(p, ln) for rid, p, ln in out.where if rid in _SECRET_RULE_IDS}
    for hit in hits:
        if (path, hit.line) in legacy:
            continue
        raw = lines[hit.line - 1] if 0 < hit.line <= len(lines) else ""
        out.add(
            hit.rule_id,
            hit.severity,
            f"Hard-coded secret ({hit.rule_id}, value {hit.redacted})",
            path,
            hit.line,
            vuln_secrets.redact_line(raw, hit.secret)[:300],
            hit.mitre,
            f"gitleaks {hit.rule_id}",
            hit.description + " Revoke and rotate it.",
            "secret",
            hit.cwe,
        )
    return len(hits)


def _run_guarddog_source(path: str, content: str, out: _Collector) -> int:
    hits = vuln_guarddog.scan_source(path, content)
    noisy = _noisy(path)
    count = 0
    for hit in hits:
        if noisy and hit.rule_id in ("npm-obfuscation", "npm-api-obfuscation", "shady-links"):
            continue  # vendor bundles and dist output are not hand-written lures
        count += 1
        if (hit.rule_id, path, hit.line) in out.where:
            continue
        out.add(hit.rule_id, hit.severity, hit.title, path, hit.line, hit.snippet, hit.mitre,
                f"GuardDog {hit.rule_id}", hit.description, hit.category, hit.cwe)
    return count


def _run_guarddog_metadata(path: str, content: str, files: dict[str, str], out: _Collector) -> int:
    folder = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
    readme = any(p.lower().startswith(folder.lower() + "readme") and "/" not in p[len(folder):] for p in files)
    hits = vuln_guarddog.scan_package_json(path, content, readme_present=readme)
    taken = {(p, ln) for rid, p, ln in out.where if rid in ("non-registry-dependency", "typosquat-dependency")}
    for hit in hits:
        if (hit.rule_id, path, hit.line) in out.where:
            continue
        if hit.rule_id == "direct_url_dependency" and (path, hit.line) in taken:
            continue  # the Socket-style dependency check already reported this line
        out.add(hit.rule_id, hit.severity, hit.title, path, hit.line, hit.snippet, hit.mitre,
                f"GuardDog {hit.rule_id}", hit.description, hit.category, hit.cwe)
    return len(hits)


# --------------------------------------------------------------------------- scan + verdict

def _offline() -> bool:
    return os.environ.get("BLUEDESK_OFFLINE", "").strip() == "1"


def _score_and_verdict(findings: list[Finding]) -> tuple[int, str]:
    if not findings:
        return 0, "CLEAN"
    worst: dict[str, str] = {}
    for f in findings:
        cur = worst.get(f.rule_id)
        if cur is None or _SEV_ORDER.index(f.severity) < _SEV_ORDER.index(cur):
            worst[f.rule_id] = f.severity
    score = sum(_SEV_WEIGHT.get(s, 0) for s in worst.values()) + min(10, len(findings) - len(worst))
    malware = [f for f in findings if f.category == "malware"]
    crit_malware = any(f.severity == "critical" for f in malware)
    high_malware = {f.rule_id for f in malware if f.severity in ("critical", "high")}
    bad_dep = any(f.rule_id == "known-malicious-dependency" for f in findings)
    if crit_malware or len(high_malware) >= 3 or bad_dep:
        return max(min(100, score), 90 if crit_malware else 80), "MALICIOUS"
    if any(f.severity in ("critical", "high", "medium") for f in findings):
        return min(max(score, 20), 79), "SUSPICIOUS"
    return min(score, 19), "CLEAN"


def scan_files(files: dict[str, str], online: bool | None = None) -> RepoScanReport:
    """Run every rule over in-memory file texts. Never executes or writes them."""
    report = RepoScanReport(target="(files)")
    if not isinstance(files, dict):
        report.verdict, report.error = "ERROR", "No files to scan."
        return report
    if online is None:
        online = not _offline()
    out = _Collector()
    packages: list[dict] = []
    clean_files = {str(p).replace("\\", "/").lstrip("/"): c for p, c in files.items() if isinstance(c, str)}
    gitleaks_hits = guarddog_hits = 0
    for path, content in sorted(clean_files.items()):
        if _skip_path(path):
            continue
        report.files_scanned += 1
        base = _basename(path).lower()
        _scan_lines(path, content, out)
        _scan_file_level(path, content, out)
        if base == "package.json" and len([p for p in packages if p.get("file")]) < 400:
            packages.extend(_scan_package_json(path, content, out, online))
            guarddog_hits += _run_guarddog_metadata(path, content, clean_files, out)
        elif base in ("package-lock.json", "yarn.lock", "npm-shrinkwrap.json"):
            _scan_lockfile(path, content, out)
        try:
            gitleaks_hits += _run_gitleaks(path, content, out)
            guarddog_hits += _run_guarddog_source(path, content, out)
        except Exception:  # noqa: BLE001 - a rule bug must never sink the whole scan
            pass
    _scan_vscode(clean_files, out)
    findings = out.findings
    findings.sort(key=lambda f: (_SEV_ORDER.index(f.severity) if f.severity in _SEV_ORDER else 9, f.file, f.line))
    report.findings = findings
    report.packages = packages
    report.score, report.verdict = _score_and_verdict(findings)
    secret_hits = sum(1 for f in findings if f.category == "secret")
    report.appsec = {
        "gitleaks_rules": vuln_secrets.RULE_COUNT,
        "gitleaks_skipped": vuln_secrets.SKIPPED_COUNT,
        "gitleaks_hits": max(gitleaks_hits, secret_hits),
        "guarddog_heuristics": vuln_guarddog.HEURISTIC_COUNT,
        "guarddog_hits": max(guarddog_hits, sum(1 for f in findings if f.source.startswith("GuardDog"))),
        "lure_hits": sum(1 for f in findings if f.category == "malware" and not f.source.startswith("GuardDog")),
    }
    return report


def scan_repo(text: str) -> RepoScanReport:
    """Parse a GitHub reference, fetch the tarball into memory, scan it. Never raises."""
    try:
        ref = parse_repo_ref(text)
    except Exception:  # noqa: BLE001
        ref = None
    if ref is None:
        return RepoScanReport(
            target=str(text)[:80] if text else "(none)",
            verdict="ERROR",
            error="Give a GitHub repo as https://github.com/owner/repo or owner/repo.",
        )
    owner, repo, branch = ref
    target = f"github.com/{owner}/{repo}" + (f" @ {branch}" if branch else "")
    try:
        files = fetch_repo_files(owner, repo, branch)
        report = scan_files(files)
    except RepoFetchError as exc:
        return RepoScanReport(target=target, verdict="ERROR", error=str(exc))
    except Exception as exc:  # noqa: BLE001 - the agent must always answer
        return RepoScanReport(target=target, verdict="ERROR", error=f"Scan failed: {exc.__class__.__name__}.")
    report.target = target
    if not files:
        report.verdict, report.error = "ERROR", "The repository has no readable text files."
    return report


# --------------------------------------------------------------------------- report text

_STEPS_MALWARE = (
    "Do not run `npm install` or `npm start`. Do not open the folder in VS Code, because its tasks run on open.",
    "Stop replying to whoever sent it. Report their profile, and report the repository at https://github.com/contact/report-abuse.",
    "If you already opened or ran it, disconnect the machine. From a clean device, rotate GitHub, npm, cloud and email credentials.",
    "Move any crypto to a new wallet. Treat browser passwords and wallet extensions as stolen.",
)
_HUNT_MALWARE = ("Hunt for BeaverTail and InvisibleFerret: `~/.npl`, `~/.n2/`, `~/.n3/`, `~/p.zi`, `~/p2.zip`, "
                 "and stray Python processes started from `$HOME`. This matches the DPRK Contagious Interview campaign.")

MAX_REPORT_CHARS = 3500


def _group(findings: list[Finding]) -> list[tuple[Finding, list[int]]]:
    """Collapse repeats of one rule in one file into a single entry with all its line numbers."""
    groups: dict[tuple[str, str], tuple[Finding, list[int]]] = {}
    for f in findings:
        key = (f.rule_id, f.file, f.title if f.category == "supply-chain" else "")
        if key in groups:
            groups[key][1].append(f.line)
        else:
            groups[key] = (f, [f.line])
    return list(groups.values())


def format_repo_report(report: RepoScanReport, detail: str = "full") -> str:
    if report.verdict == "ERROR":
        return (f"**Vuln Agent: ERROR** for `{report.target}`\n\n{report.error or 'Unknown error.'}\n\n"
                "Check the repository name and try again. Private repositories need a GitHub token.")
    target = f"`{report.target}`" if report.target and report.target != "(files)" else "the submitted files"
    head = f"**Vuln Agent: {report.verdict} ({report.score}/100)** for {target}"
    malware = any(f.category == "malware" and f.severity in ("critical", "high") for f in report.findings)
    bad_deps = [p for p in report.packages if p.get("malicious")]
    secrets = any(f.category == "secret" for f in report.findings)
    if report.verdict == "MALICIOUS" and malware:
        bottom = ("**Do NOT clone, open in VS Code, or npm install this repository.** "
                  "It contains malware that runs when you open or install it.")
        steps = list(_STEPS_MALWARE)
    elif report.verdict == "MALICIOUS":
        names = ", ".join(f"`{p['name']}`" for p in bad_deps[:3]) or "known-malicious releases"
        bottom = (f"This project pins hijacked npm releases ({names}). "
                  "Do NOT npm install this tree until you apply the safe pins below.")
        steps = ["Pin each flagged package to the safe version listed below.",
                 "Delete `node_modules` and the flagged lockfile entries, then run `npm cache clean --force`.",
                 "Rotate any token that an earlier install could have read."]
    elif report.verdict == "SUSPICIOUS":
        bottom = "This repository has risky code or exposed secrets. Review the findings before you run anything from it."
        steps = (["Revoke and rotate each committed secret now."] if secrets else []) + [
            "Read every install script before you run `npm install`.",
            "Ask the author to explain any obfuscated or encoded code."]
    else:
        bottom = (f"We found no malicious patterns in {report.files_scanned} files. "
                  "This is a static scan, so it does not prove the code is safe.")
        steps = ["Keep dependencies pinned and re-scan after each release."]
    groups = _group(report.findings)
    short = detail == "short"

    lines = [head, "", bottom]
    if groups:
        lines += ["", "**What we found**"]
        for f, nums in groups[:3]:
            more = f" and {len(nums) - 1} more lines" if len(nums) > 1 else ""
            tags = f" (MITRE {f.mitre})" if short else ""
            lines.append(f"- {f.severity.capitalize()}: {f.title} at `{f.file}:{nums[0]}`{more}{tags}")
    lines += ["", "**What to do now**"]
    lines += [f"{i}. {s}" for i, s in enumerate(steps[: 2 if short else 4], 1)]

    osv = {p.get("osv") for p in report.packages}
    appsec = report.appsec or {}
    sources = ["gitleaks", "GuardDog heuristics"] if short else [
        f"gitleaks ({appsec.get('gitleaks_rules', vuln_secrets.RULE_COUNT)} rules)",
        f"GuardDog heuristics ({appsec.get('guarddog_heuristics', vuln_guarddog.HEURISTIC_COUNT)})"]
    if report.packages:
        sources.append("OSV.dev" if "checked" in osv else "local advisory table")
    sources.append("BlueDesk lure rules")
    footer = ["", "Checked by: " + ", ".join(sources) + "."]
    if short:
        return "\n".join(lines + footer)

    details = ["", "**Details**", f"- Scanned {report.files_scanned} files and found {len(report.findings)} issues."]
    if appsec:
        osv_note = f"{len(report.packages)} deps" + ("" if "checked" in osv else " (local table)")
        details.append(
            f"- AppSec summary: gitleaks: {appsec.get('gitleaks_rules', 0)} rules, {appsec.get('gitleaks_hits', 0)} hits; "
            f"GuardDog: {appsec.get('guarddog_heuristics', 0)} heuristics, {appsec.get('guarddog_hits', 0)} hits; "
            f"OSV: {osv_note}; BlueDesk lure rules: {appsec.get('lure_hits', 0)} hits.")
    flagged = [p for p in report.packages if p.get("advisories") or p.get("issues")]
    if flagged:
        note = "OSV live" if "checked" in osv else ("OSV unreachable, local table only" if "unreachable" in osv else "local table")
        details.append(f"- Dependency audit: {len(report.packages)} deps checked ({note}), {len(flagged)} flagged.")
        for p in flagged[:6]:
            status = "MALICIOUS" if p.get("malicious") else ("vulnerable" if p.get("advisories") else "check")
            ids = ", ".join(p.get("advisories", [])[:3]) or "; ".join(p.get("issues", []))
            fix = f" Fix: {p['fix']}." if p.get("fix") else ""
            details.append(f"  - {p['name']} {p.get('exact_version') or p.get('spec')} → {status} ({ids}).{fix}")
    if report.verdict == "MALICIOUS" and malware:
        details.append("- " + _HUNT_MALWARE)
    rest = groups[3:]
    extra = ["- Also found: " + "; ".join(f"{f.title} at `{f.file}:{nums[0]}`" for f, nums in rest[:2])
             + (f"; and {len(rest) - 2} more." if len(rest) > 2 else ".")] if rest else []
    evidence = [f"- Evidence at `{f.file}:{nums[0]}`: `{f.snippet}`" for f, nums in groups[:2] if f.snippet]
    mitre = sorted({part.strip() for f, _ in groups[:5] for part in str(f.mitre).split(",") if part.strip()})
    cwes = sorted({f.cwe for f, _ in groups[:5] if f.cwe})
    if mitre:
        extra.append("- MITRE ATT&CK: " + ", ".join(mitre[:6]) + (". Weaknesses: " + ", ".join(cwes[:5]) if cwes else "") + ".")
    text = "\n".join(lines + details + evidence + extra + footer)
    if len(text) > MAX_REPORT_CHARS:
        text = text[: MAX_REPORT_CHARS - 20].rsplit("\n", 1)[0] + "\n(report truncated)"
    return text
