"""GuardDog npm heuristics for the Vuln agent, ported to stdlib Python regex and light data-flow checks.

Source: DataDog GuardDog, Apache License 2.0, https://github.com/DataDog/guarddog
  - Source-code rules: guarddog/analyzer/sourcecode/*.yml at tag v2.10.0 (the last release that ships the
    npm semgrep rules): npm-install-script, npm-exec-base64, npm-obfuscation, npm-serialize-environment,
    npm-silent-process-execution, npm-steganography, npm-dll-hijacking, npm-exfiltrate-sensitive-data,
    npm-api-obfuscation, shady-links. Rule ids are kept. Semgrep taint mode is approximated: a source must
    reach the sink on the same line or through a variable assigned from the source in the same file.
  - Metadata rules that work on package.json alone (guarddog/analyzer/metadata/npm): typosquatting,
    direct_url_dependency, empty_information. Rules that need registry data (release_zero,
    potentially_compromised_email_domain, unclaimed_maintainer_email_domain, deceptive_author,
    npm_metadata_mismatch) and bundled_binary (we never read binaries) are skipped.
Every hit carries a severity, a CWE where one applies, and a MITRE ATT&CK technique.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from bluedesk.skills.supply_chain import TOP_NPM, _edit1, _NOT_SQUATS


@dataclass(frozen=True)
class GuardDogHit:
    rule_id: str
    severity: str
    title: str
    line: int
    snippet: str
    cwe: str
    mitre: str
    description: str
    category: str = "malware"  # malware | supply-chain


SOURCE_RULES = (
    "npm-exec-base64", "npm-obfuscation", "npm-serialize-environment", "npm-silent-process-execution",
    "npm-steganography", "npm-dll-hijacking", "npm-exfiltrate-sensitive-data", "npm-api-obfuscation", "shady-links",
)
METADATA_RULES = ("npm-install-script", "typosquatting", "direct_url_dependency", "empty_information")
HEURISTIC_COUNT = len(SOURCE_RULES) + len(METADATA_RULES)

_JS_EXT = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte")
_SHADY_EXT = _JS_EXT + (".json", ".py", ".go")
_MAX_LINE = 3000
_MAX_BYTES = 768 * 1024
_COMMENT = re.compile(r"^\s*(?://|/\*|\*|#\s)")
_TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec)/|(?:^|/)test_", re.I)

# --------------------------------------------------------------------------- npm-obfuscation
_OBFUSCATION = (
    ("while (!![])", re.compile(r"while\s*\(\s*!!\s*\[\s*\]\s*\)")),
    ("for (var x = +!!false; ...)", re.compile(r"for\s*\(\s*var\s+[\w$]+\s*=\s*\+\s*!!\s*false\s*;")),
    ("global[Buffer.from(...)]", re.compile(r"\bglobal\s*\[\s*Buffer\.from\s*\(")),
    ("_0x name-mangled function", re.compile(r"function\s+_0x[a-zA-Z0-9]*\s*\(")),
    ("_0x name-mangled parameter", re.compile(r"function\s*[\w$]*\s*\([^)]*\b_0x[a-zA-Z0-9]+\b[^)]*\)\s*\{")),
    ("string-array mapping", re.compile(
        r"function\s+([\w$]+)\s*\(\s*\)\s*\{\s*(?:var|const|let)\s+([\w$]+)\s*=\s*\[[^\]]*\]\s*;\s*\1\s*=\s*function\s*\(\s*\)"
        r"\s*\{\s*return\s+\2\s*;?\s*\}\s*;?\s*return\s+\1\s*\(\s*\)\s*;?\s*\}")),
    ("JSFuck", re.compile(r"^\s*[\[\]\(\)\+\!]{10,}\s*$")),
    ("Dean Edwards packer", re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)")),
)
_CAESAR_FN = re.compile(r"(?:function\s+([\w$]+)\s*\([^)]*\)\s*\{[^}]{0,400}?String\.fromCharCode|([\w$]+)\s*=\s*String\.fromCharCode\b)")

# --------------------------------------------------------------------------- npm-serialize-environment
_SERIALIZE_ENV = re.compile(r"JSON\.stringify\s*\(\s*process\s*(?:\.\s*env|\[\s*(['\"`])env\1\s*\])\s*\)")

# --------------------------------------------------------------------------- npm-exec-base64
_B64_SRC = r"(?:Buffer\.from|atob)\s*\("
_EXEC_B64_INLINE = re.compile(r"\beval\s*\([^\n]{0,200}?" + _B64_SRC + r"|new\s+Function\s*\([^\n]{0,200}?" + _B64_SRC)
_B64_ASSIGN = re.compile(r"(?:const|let|var)?\s*([\w$]+)\s*=\s*[^;\n]{0,120}?" + _B64_SRC)
_FN_ASSIGN = re.compile(r"([\w$]+)\s*=\s*new\s+Function\s*\(")

# --------------------------------------------------------------------------- npm-silent-process-execution
_CHILD_PROCESS = re.compile(r"""(?:require\s*\(\s*|from\s+)['"](?:node:)?child_process['"]""")
_SILENT_CALL = re.compile(
    r"\b(?:exec|execSync|spawn|spawnSync)\s*\((?:[^;]{0,400}?)\{\s*detached\s*:\s*true\s*,\s*stdio\s*:\s*['\"]ignore['\"]\s*\}",
    re.S,
)

# --------------------------------------------------------------------------- npm-steganography
_IMG_LIT = re.compile(r"""['"`][^'"`\n]*?\.(?:jpeg|jpg|png|gif|bmp|tiff|webp|ico|psd|svg|ai|eps|raf|cr2|nef|arw|orf|dng|indd|xcf)['"`]""", re.I)
_STEG_PAYLOAD = re.compile(r"Buffer\.from|steggy\.reveal")
_EVAL = re.compile(r"\beval\s*\(")

# --------------------------------------------------------------------------- npm-dll-hijacking
_DLL_STRING = (
    re.compile(r"(?i)\.exe\s+[^'\"`\n]*?\.dll\b"),
    re.compile(r"(?i)/bin/\S+\s+[^'\"`\n]*?\.so\b"),
    re.compile(r"LD_PRELOAD"),
    re.compile(r"(?i)\bcontrol(?:\.exe)?\s+\S+\.cpl\b"),
    re.compile(r"(?i)\bcmstp(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\bInstallUtil(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\bmshta(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\bmsiexec(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\bodbcconf(?:\.exe)?\s+.*\{\s*REGSVR\s+\S+\s*\}"),
    re.compile(r"(?i)\bregsvcs(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\bregasm(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\bregsvr32(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\brundll32(?:\.exe)?\s+\S+"),
    re.compile(r"(?i)\bverclsid(?:\.exe)?\s+.*\{\s*\S+\s*\}"),
    re.compile(r"(?i)\bmavinject(?:\.exe)?\s+\d+\s+/INJECTRUNNING\s+\S+"),
    re.compile(r"(?i)\bmmc(?:\.exe)?\s+-Embedding\s+\S+\.ms"),
)
_DLL_INJECTION = re.compile(r"\.(?:WriteProcessMemory|CreateRemoteThread|LoadLibraryA)\b")
_DLL_WRITE = re.compile(r"\.(?:writeFileSync|writeFile|appendFile)\s*\([^\n]*?['\"`][^'\"`\n]*\.(?:dll|so)['\"`]", re.I)
_EXE_STR = re.compile(r"""['"`][^'"`\n]*?(?:\.exe|/bin/[^'"`\s]+)[^'"`\n]*['"`]""", re.I)

# --------------------------------------------------------------------------- npm-exfiltrate-sensitive-data
_SENSITIVE_FILE = r"(?:/etc/passwd|\.aws/credentials|\.docker/config\.json|/\.kube/config|/etc/hosts|\.ssh/id_rsa)"
_EXFIL_SOURCE = re.compile(
    r"process\.env\b(?!\s*\.\s*[A-Za-z_$])(?!\s*\[)"  # the whole environment, not one named variable
    r"|\bos\s*\.\s*(?:homedir|hostname|userInfo)\s*\(\s*\)"
    r"|\.(?:readFileSync|readFile|createReadStream|open|access)\s*\([^\n]{0,160}?" + _SENSITIVE_FILE
)
_HTTP_REQUIRE = re.compile(r"""(?:require\s*\(\s*|from\s+)['"](?:node:)?(?:https?|axios|node-fetch|firebase|request|got)['"]|new\s+Firebase\s*\(""")
_EXFIL_SINK = re.compile(r"\b[\w$]+(?:\.[\w$]+)*\.(?:request|get|post|write|push)\s*\(|\b(?:fetch|axios)\s*\(")
_TAINT_ASSIGN = re.compile(r"(?:const|let|var)?\s*([\w$]+)\s*=\s*([^;\n]+)")

# --------------------------------------------------------------------------- npm-api-obfuscation
# GuardDog flags module["fn"](...) and Reflect.get(module, "fn")(...). We keep it to the dangerous
# APIs malware hides this way, since obj["key"]() alone is common in ordinary code.
_API_NAMES = r"(?:exec|execSync|execFile|spawn|spawnSync|fork|eval|Function|require|readFileSync|writeFileSync|request|get|post|createRequire|runInNewContext|runInThisContext)"
_API_OBF = re.compile(
    r"\b[A-Za-z_][\w]*\s*\[\s*(['\"`])" + _API_NAMES + r"\1\s*\]\s*(?:\.(?:call|apply|bind)\s*\()?\s*\("
    r"|Reflect\.get\s*\(\s*[A-Za-z_][\w]*\s*,\s*(['\"`])" + _API_NAMES + r"\2\s*\)\s*(?:\.(?:call|apply|bind))?\s*\("
    r"|Object\.getOwnPropertyDescriptor\s*\(\s*[A-Za-z_][\w]*\s*,\s*(['\"`])" + _API_NAMES + r"\3\s*\)\s*\.value"
)

# --------------------------------------------------------------------------- shady-links
_SHADY = (
    r"(bit\.ly)\b",
    r"(workers\.dev|appdomain\.cloud|ngrok\.io|termbin\.com|localhost\.run|webhook\.(?:site|cool)|oastify\.com|"
    r"burpcollaborator\.(?:me|net)|trycloudflare\.com)\b",
    r"(oast\.(?:pro|live|site|online|fun|me)|ply\.gg|pipedream\.net|dnslog\.cn|webhook-test\.com|typedwebhook\.tools|"
    r"beeceptor\.com|ngrok-free\.(?:app|dev))\b",
    r"(discord\.com|transfer\.sh|filetransfer\.io|sendspace\.com|backblazeb2\.com|paste\.ee|pastebin\.com|hastebin\.com|"
    r"ghostbin.site|api\.telegram\.org|rentry\.co)\b",
    r"(ipinfo\.io|checkip\.dyndns\.org|\bip\.me|jsonip\.com|ipify\.org|ifconfig\.me)\b",
    r"(files\.catbox\.moe)\b",
)
_SHADY_DOMAIN = re.compile(r"((?:https?://)?[^\n\[/\?#\"']*?(?:" + "|".join(_SHADY) + "))")
_SHADY_TLD = re.compile(
    r"(https?://[^\n\[/\?#\"']*?\.(?:link|xyz|tk|ml|ga|cf|gq|pw|top|club|mw|bd|ke|am|sbs|date|quest|cd|bid|ws|icu|cam|uno|email|stream|zip)\b)"
)
_SHADY_IPV4 = re.compile(r"(https?://[^\n\[/\?#\"']*?(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}))")
_SHADY_IPV6 = re.compile(r"(https?://[^\n\[/\?#\"']*?(?:\[(?:(?:[A-Fa-f0-9]{1,4}:){0,7}|:):?[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){0,7}\]))")
_SHADY_EXCLUDE = re.compile(
    r"(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])|127\.\d{1,3})\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|localhost(?!\.run)"
    r"|1\.1\.1\.1|8\.8\.8\.8|169\.254\.\d{1,3}\.\d{1,3}|\[fd00:ec2::254\]|discord\.com/(?:invite|oauth2/authorize)"
)
_STRING = re.compile(r"""(['"`])((?:\\.|(?!\1)[^\\\n])*)\1""")


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    return "." + name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


class _Hits:
    def __init__(self) -> None:
        self.items: list[GuardDogHit] = []
        self._seen: set[tuple[str, int]] = set()

    def add(self, rule_id, severity, title, line, snippet, cwe, mitre, description, category="malware"):
        key = (rule_id, int(line))
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append(GuardDogHit(rule_id, severity, title, int(line), snippet[:300], cwe, mitre, description, category))


def _shady_in(line: str) -> str:
    for match in _STRING.finditer(line):
        literal = match.group(2)
        for pattern in (_SHADY_DOMAIN, _SHADY_TLD, _SHADY_IPV4, _SHADY_IPV6):
            hit = pattern.search(literal)
            if hit and not _SHADY_EXCLUDE.search(hit.group(1)):
                return hit.group(1)
    return ""


def scan_source(path: str, content: str) -> list[GuardDogHit]:
    """GuardDog npm source-code heuristics over one file. Never executes it."""
    ext = _ext(path)
    if not isinstance(content, str) or ext not in _SHADY_EXT or not content:
        return []
    text = content[:_MAX_BYTES]
    lines = text.split("\n")
    out = _Hits()
    js = ext in _JS_EXT

    if not _TEST_PATH.search(path):
        for idx, line in enumerate(lines, 1):
            if len(line) > _MAX_LINE or _COMMENT.match(line):
                continue
            host = _shady_in(line)
            if host:
                out.add("shady-links", "medium", f"URL to a suspicious domain ({host.split('//')[-1][:60]})", idx, line,
                        "CWE-829", "T1071.001, T1567",
                        "GuardDog: a URL on a URL shortener, tunnel, paste or exfil service, a risky TLD, or a raw IP.")
    if not js:
        return out.items

    has_cp = bool(_CHILD_PROCESS.search(text))
    has_http = bool(_HTTP_REQUIRE.search(text)) or "fetch(" in text
    b64_vars: set[str] = set()
    fn_vars: set[str] = set()
    tainted: set[str] = set()
    caesar = {m.group(1) or m.group(2) for m in _CAESAR_FN.finditer(text)}
    for idx, line in enumerate(lines, 1):
        if len(line) > _MAX_LINE:
            probe = line[:_MAX_LINE]
        else:
            probe = line
        if _COMMENT.match(probe):
            continue
        # npm-obfuscation
        for label, pattern in _OBFUSCATION:
            if pattern.search(probe):
                out.add("npm-obfuscation", "medium", f"Obfuscation pattern used by malware ({label})", idx, probe,
                        "", "T1027", "GuardDog npm-obfuscation: a common JavaScript obfuscator idiom.")
                break
        if caesar and re.search(r"\b(?:" + "|".join(map(re.escape, caesar)) + r")\s*\(\s*['\"]", probe) and "fromCharCode" not in probe:
            out.add("npm-obfuscation", "medium", "Obfuscation pattern used by malware (character-code cipher)", idx, probe,
                    "", "T1027", "GuardDog npm-obfuscation: strings are decoded through String.fromCharCode.")
        # npm-serialize-environment
        if _SERIALIZE_ENV.search(probe):
            out.add("npm-serialize-environment", "high", "Serializes the whole process.env", idx, probe, "CWE-526",
                    "T1552.001, T1082", "GuardDog: JSON.stringify(process.env) collects every secret in the environment.")
        # npm-exec-base64
        for m in _B64_ASSIGN.finditer(probe):
            b64_vars.add(m.group(1))
        for m in _FN_ASSIGN.finditer(probe):
            fn_vars.add(m.group(1))
        exec_b64 = bool(_EXEC_B64_INLINE.search(probe))
        if not exec_b64 and b64_vars:
            exec_b64 = bool(re.search(r"\beval\s*\(\s*(?:" + "|".join(map(re.escape, b64_vars)) + r")\b", probe))
        if not exec_b64 and fn_vars:
            fn_call = re.search(r"\b(?:" + "|".join(map(re.escape, fn_vars)) + r")\s*\(", probe)
            exec_b64 = bool(fn_call) and (bool(re.search(_B64_SRC, probe[fn_call.end():])) or bool(
                b64_vars and re.search(r"\b(?:" + "|".join(map(re.escape, b64_vars)) + r")\b", probe[fn_call.end():])))
        if exec_b64:
            out.add("npm-exec-base64", "high", "Runs base64-decoded code with eval or new Function", idx, probe, "CWE-95",
                    "T1027, T1059.007", "GuardDog: decoding a payload at runtime hides it from static review.")
        # npm-dll-hijacking
        strings = " ".join(m.group(2) for m in _STRING.finditer(probe))
        if strings and any(p.search(strings) for p in _DLL_STRING):
            out.add("npm-dll-hijacking", "high", "Loads a library or binary through a trusted system program", idx, probe,
                    "CWE-427", "T1574.001, T1218", "GuardDog: DLL side-loading, LD_PRELOAD or system binary proxy execution.")
        elif _DLL_INJECTION.search(probe):
            out.add("npm-dll-hijacking", "high", "Calls Windows process-injection APIs", idx, probe, "CWE-427",
                    "T1055.001", "GuardDog: WriteProcessMemory, CreateRemoteThread or LoadLibraryA from JavaScript.")
        elif _DLL_WRITE.search(probe) and _EXE_STR.search(text):
            out.add("npm-dll-hijacking", "high", "Writes a DLL or .so next to an executable it launches", idx, probe,
                    "CWE-427", "T1574.001", "GuardDog: phantom DLL, a library is dropped where a program will load it.")
        # npm-api-obfuscation
        if _API_OBF.search(probe):
            out.add("npm-api-obfuscation", "medium", "Calls a sensitive API through bracket or Reflect syntax", idx, probe,
                    "", "T1027", "GuardDog: module['exec']() style calls evade simple static detection.")
        # npm-exfiltrate-sensitive-data (taint-lite)
        if has_http:
            assign = _TAINT_ASSIGN.match(probe.strip())
            if assign and (_EXFIL_SOURCE.search(assign.group(2)) or (tainted and re.search(
                    r"\b(?:" + "|".join(map(re.escape, tainted)) + r")\b", assign.group(2)))):
                tainted.add(assign.group(1))
            sink = _EXFIL_SINK.search(probe)
            if sink:
                args = probe[sink.end():]
                if _EXFIL_SOURCE.search(args) or (tainted and re.search(
                        r"\b(?:" + "|".join(map(re.escape, tainted)) + r")\b", args)):
                    out.add("npm-exfiltrate-sensitive-data", "high", "Sends environment, host or credential data over the network",
                            idx, probe, "CWE-200", "T1041, T1552.001",
                            "GuardDog: data from process.env, os.hostname()/homedir()/userInfo() or a credential file reaches an HTTP call.")
    # npm-silent-process-execution
    if has_cp:
        for m in _SILENT_CALL.finditer(text):
            line = _line_of(text, m.start())
            out.add("npm-silent-process-execution", "high", "Starts a detached process with its output hidden", line,
                    lines[line - 1], "CWE-78", "T1059.007, T1564", "GuardDog: child_process with detached: true and stdio: 'ignore'.")
    # npm-steganography
    if _IMG_LIT.search(text) and _STEG_PAYLOAD.search(text):
        for idx, line in enumerate(lines, 1):
            if _EVAL.search(line) and len(line) <= _MAX_LINE:
                out.add("npm-steganography", "high", "Executes data hidden inside an image", idx, line, "CWE-506",
                        "T1027.003, T1059.007", "GuardDog: a payload is read from an image file and passed to eval.")
                break
    return out.items


# --------------------------------------------------------------------------- package.json metadata

# GuardDog npm-install-script allowlist, verbatim.
_INSTALL_ALLOW = re.compile(
    r'^(?:npx patch-package|nuxt prepare|npx only-allow pnpm|prisma generate|ibmtelemetry --config=telemetry.yml|'
    r'husky install|tsc \|\| exit 0|patch-package|husky|echo "preinstall script")$'
)
_GITHUB_SHORT = re.compile(r"^([\w\-\.]+)/([\w\-\.]+)")
_URL_SCHEMES = ("http:", "https:", "git:", "git+ssh:", "git+http:", "git+https:", "git+file:")


def _typosquat_target(name: str) -> str:
    """GuardDog typosquatting: one edit, adjacent swap, or hyphen permutation of a popular package."""
    bare = name.split("/")[-1].lower()
    if not bare or bare in TOP_NPM or name.lower() in TOP_NPM or bare in _NOT_SQUATS or len(bare) < 4:
        return ""
    for popular in TOP_NPM:
        if len(popular) < 4:
            continue
        if _edit1(bare, popular):
            return popular
        if "-" in bare and "-" in popular and sorted(bare.split("-")) == sorted(popular.split("-")):
            return popular
    return ""


def scan_package_json(path: str, content: str, readme_present: bool = True) -> list[GuardDogHit]:
    """GuardDog npm metadata heuristics that only need package.json (plus whether a README sits beside it)."""
    try:
        pkg = json.loads(content)
    except (ValueError, TypeError):
        return []
    if not isinstance(pkg, dict):
        return []
    out = _Hits()

    def line_of(token: str) -> int:
        idx = content.find(token)
        return _line_of(content, idx) if idx >= 0 else 1

    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    for hook in ("preinstall", "install", "postinstall"):
        cmd = scripts.get(hook)
        if isinstance(cmd, str) and not _INSTALL_ALLOW.match(cmd.strip()):
            out.add("npm-install-script", "low", f"npm {hook} script runs on install", line_of(f'"{hook}"'),
                    f'"{hook}": "{cmd}"', "CWE-829", "T1195.002, T1059.007",
                    "GuardDog: install hooks run automatically on npm install.", "supply-chain")
    name = pkg.get("name") if isinstance(pkg.get("name"), str) else ""
    target = _typosquat_target(name) if name else ""
    if target:
        out.add("typosquatting", "medium", f"Package name {name} is one edit from popular package {target}",
                line_of('"name"'), f'"name": "{name}"', "CWE-1357", "T1195.002",
                "GuardDog: the package name imitates a popular npm package.", "supply-chain")
    for field in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = pkg.get(field) if isinstance(pkg.get(field), dict) else {}
        for dep, spec in deps.items():
            if not isinstance(spec, str):
                continue
            low = spec.strip().lower()
            if low.startswith(_URL_SCHEMES) or _GITHUB_SHORT.match(spec.strip()):
                out.add("direct_url_dependency", "medium", f"Dependency {dep} comes from a direct URL or GitHub repo",
                        line_of(f'"{dep}"'), f'"{dep}": "{spec}"', "CWE-494", "T1195.001",
                        "GuardDog: URL dependencies are mutable and can inject untrusted code.", "supply-chain")
    description = pkg.get("description")
    if not readme_present and not (isinstance(description, str) and description.strip()):
        out.add("empty_information", "low", "Package has no README and no description", 1, f'"name": "{name}"', "",
                "T1195.002", "GuardDog: packages without any description are more often throwaway or malicious.",
                "supply-chain")
    return out.items
