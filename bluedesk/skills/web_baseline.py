"""Passive web baseline for allowlisted, consented hosts. Pure stdlib.

This is a small, OWASP ZAP baseline-style passive assessment. It never sends
exploit payloads, never fuzzes, never brute-forces, and never tries to log in.
Every request is a plain HEAD or GET with a timeout. Rules are modeled on:

- OWASP ZAP passive scan rules (rule ids are quoted on each finding),
  https://www.zaproxy.org/docs/alerts/
- Mozilla HTTP Observatory scoring (start at 100, modifiers, A+ to F),
  https://github.com/mozilla/http-observatory/blob/main/httpobs/docs/scoring.md
- testssl.sh and sslyze basic checks (protocol, cipher, certificate validity,
  expiry, self-signed, hostname match),
- nuclei `http/misconfiguration` and `http/exposures` info templates, reduced
  to one safe request per path with strict content checks.

Scope rules: the host must be on the BlueDesk allowlist (re-checked here even
though the caller already checked it). scanme.nmap.org gets TCP plus the TLS
handshake and header GET of `/` only, no exposure probes. At most 25 HTTP
requests per assessment, about 5 per second, inside a 15 second budget.

Day-one recon extras (bluedesk/skills/offsec_recon.py): nuclei exposure
templates (MIT), SPF/DMARC/MX email posture over DNS-over-HTTPS (dns.google,
never the target), mixed content, HSTS preload readiness, and a technology
fingerprint. The 3 DNS lookups run concurrently with the HTTP checks.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

from bluedesk.skills import offsec_recon as recon

USER_AGENT = "BlueDesk-OffSec/1.0 (authorized passive baseline)"
MAX_REQUESTS = 25
MIN_INTERVAL = 0.2  # about 5 requests per second
OP_TIMEOUT = 4.0
BODY_LIMIT = 65536
SEVERITIES = ("critical", "high", "medium", "low", "info")
_PORTS = (80, 443)
_HEADER_ONLY_HOSTS = frozenset({"scanme.nmap.org"})

EXPOSURE_PATHS = (
    "/.git/HEAD",
    "/.env",
    "/.DS_Store",
    "/server-status",
    "/phpinfo.php",
    "/actuator/env",
    "/actuator/health",
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/package.json",
    "/config.json",
    "/robots.txt",
    "/.well-known/security.txt",
    "/sitemap.xml",
)


@dataclass(frozen=True)
class BaselineFinding:
    id: str
    severity: str
    title: str
    evidence: str
    remediation: str
    owasp: str
    cwe: str
    source: str


@dataclass
class BaselineReport:
    host: str
    grade: str = "F"
    score: int = 0
    findings: list[BaselineFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tcp: dict[int, bool] = field(default_factory=dict)
    tls: dict[str, object] = field(default_factory=dict)
    requests: int = 0
    elapsed: float = 0.0
    refused: bool = False
    error: str = ""
    email: dict[str, object] = field(default_factory=dict)
    surface: dict[str, object] = field(default_factory=dict)
    dns_lookups: int = 0

    def counts(self) -> dict[str, int]:
        out = {name: 0 for name in SEVERITIES}
        for item in self.findings:
            out[item.severity] = out.get(item.severity, 0) + 1
        return out


@dataclass
class _Response:
    status: int
    headers: list[tuple[str, str]]
    body: bytes = b""

    def header(self, name: str) -> str:
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return ""

    def all(self, name: str) -> list[str]:
        name = name.lower()
        return [value for key, value in self.headers if key.lower() == name]


class _Budget(Exception):
    """Raised internally when the time or request budget is spent."""


class _Session:
    """Holds the deadline, the request counter, and the pacing for one host."""

    def __init__(self, host: str, budget_s: float, report: BaselineReport):
        self.host = host
        self.deadline = time.monotonic() + max(0.5, float(budget_s))
        self.report = report
        self._last = 0.0

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def timeout(self) -> float:
        left = self.remaining()
        if left <= 0.2:
            raise _Budget()
        return min(OP_TIMEOUT, left - 0.1)

    def request(self, scheme: str, method: str, path: str) -> _Response | None:
        """One HEAD or GET to the allowlisted host. None on any network error."""
        if self.report.requests >= MAX_REQUESTS:
            raise _Budget()
        wait = self._last + MIN_INTERVAL - time.monotonic()
        if wait > 0:
            if wait >= self.remaining():
                raise _Budget()
            time.sleep(wait)
        timeout = self.timeout()
        self._last = time.monotonic()
        self.report.requests += 1
        return _http(scheme, self.host, method, path, timeout)


def _http(scheme: str, host: str, method: str, path: str, timeout: float) -> _Response | None:
    conn = None
    try:
        if scheme == "https":
            context = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, 80, timeout=timeout)
        conn.request(method, path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        resp = conn.getresponse()
        body = b""
        if method == "GET":
            body = resp.read(BODY_LIMIT)
        return _Response(resp.status, list(resp.getheaders()), body)
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _tcp(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _allowlisted(host: str) -> str:
    try:
        from bluedesk.logic import allowlisted_host

        return allowlisted_host(host)
    except Exception:
        return ""


def assess(host: str, budget_s: float = 15.0) -> BaselineReport:
    """Run the passive baseline on one allowlisted host. Never raises.

    The caller must already have checked consent and the allowlist. The
    allowlist is checked again here, and a refused host gets no socket.
    """
    started = time.monotonic()
    clean = _allowlisted(host or "")
    report = BaselineReport(host=clean or str(host or ""))
    if not clean:
        report.refused = True
        report.error = "not on the allowlist. No connection was opened."
        report.grade, report.score = "-", 0
        return report
    session = _Session(clean, min(float(budget_s or 15.0), 15.0), report)
    try:
        _run(session, report)
    except _Budget:
        report.notes.append("Time or request budget reached. Remaining checks were skipped.")
    except Exception as exc:  # never raise to the agent
        report.error = f"assessment stopped ({exc.__class__.__name__})."
    try:
        report.score, report.grade = grade(report)
    except Exception:
        report.score, report.grade = 0, "F"
    report.elapsed = round(time.monotonic() - started, 1)
    return report


def _start_email(session: _Session, report: BaselineReport) -> threading.Thread | None:
    """SPF/DMARC/MX lookups to dns.google in the background. Never touches the target."""
    if session.host in _HEADER_ONLY_HOSTS:
        return None
    domain = recon.registrable_domain(session.host)
    deadline = min(time.monotonic() + recon.DOH_TIMEOUT + 0.5, session.deadline - 0.5)

    def work() -> None:
        try:
            report.email = recon.lookup_email(domain, deadline)
        except Exception:
            report.email = {"domain": domain, "known": False}

    thread = threading.Thread(target=work, name="bluedesk-email-posture", daemon=True)
    thread.start()
    return thread


def _finish_email(thread: threading.Thread | None, session: _Session, report: BaselineReport) -> None:
    if thread is None:
        return
    thread.join(max(0.0, min(recon.DOH_TIMEOUT + 0.5, session.deadline - time.monotonic())))
    info = report.email if isinstance(report.email, dict) else {}
    report.dns_lookups = int(info.get("lookups", 0) or 0)
    if not info.get("known"):
        report.notes.append(f"Email posture unknown: DNS-over-HTTPS lookups for {info.get('domain') or 'the domain'} failed.")
        return
    report.findings.extend(_f(*item) for item in recon.email_findings(info, session.host))


def _run(session: _Session, report: BaselineReport) -> None:
    email = _start_email(session, report)
    try:
        _run_http(session, report)
    finally:
        _finish_email(email, session, report)


def _run_http(session: _Session, report: BaselineReport) -> None:
    host = session.host
    for port in _PORTS:
        report.tcp[port] = _tcp(host, port, session.timeout())
    if not any(report.tcp.values()):
        report.notes.append("Ports 80 and 443 are closed or unreachable. No HTTP checks ran.")
        return
    if report.tcp.get(443):
        report.tls = _tls_info(host, session.timeout())
        report.findings.extend(tls_findings(report.tls, host))
    scheme = "https" if report.tcp.get(443) else "http"
    if report.tcp.get(80) and report.tcp.get(443):
        first = session.request("http", "GET", "/")
        report.findings.extend(redirect_findings(first, host))
        report.tls["http_redirect"] = _redirects_to_https(first, host)
    elif report.tcp.get(80):
        report.findings.append(_NO_TLS)
    root = _get_root(session, scheme)
    if root is None:
        report.notes.append(f"GET {scheme}://{host}/ failed. Header checks were skipped.")
    else:
        report.notes.append(f"GET {scheme}://{host}/ returned HTTP {root.status}.")
        report.findings.extend(header_findings(root, https=scheme == "https"))
        _surface_from_root(report, root, https=scheme == "https")
    if host in _HEADER_ONLY_HOSTS:
        report.notes.append(f"{host}: TCP, TLS, and the header GET of / only. Exposure probes skipped.")
        return
    found, notes = _probe_exposures(session, scheme)
    report.findings.extend(found)
    report.notes.extend(notes)


def _surface_from_root(report: BaselineReport, root: _Response, https: bool) -> None:
    """Zero-request extras on GET /: mixed content, HSTS preload readiness, tech fingerprint."""
    if https and _is_html(root):
        report.findings.extend(_f(*item) for item in recon.mixed_findings(root.body, https))
    if https:
        ready, missing = recon.hsts_preload(root.header("Strict-Transport-Security"), report.tls.get("http_redirect"))
        report.surface["hsts_preload"] = "ready" if ready else "not ready (" + ", ".join(missing) + ")"
    report.surface["tech"] = recon.fingerprint(root.headers, root.body if _is_html(root) else b"")


def _get_root(session: _Session, scheme: str) -> _Response | None:
    path = "/"
    resp = None
    for _hop in range(4):  # the first GET plus up to 3 same-host redirects
        resp = session.request(scheme, "GET", path)
        if resp is None or resp.status not in (301, 302, 303, 307, 308):
            return resp
        location = resp.header("Location")
        target = urllib.parse.urljoin(f"{scheme}://{session.host}{path}", location)
        parsed = urllib.parse.urlparse(target)
        if (parsed.hostname or "").lower() != session.host or parsed.scheme not in ("http", "https"):
            session.report.notes.append("Redirect leaves the allowlisted host. Not followed.")
            return resp
        scheme = parsed.scheme
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
    return resp


# --------------------------------------------------------------------------- TLS


def _tls_info(host: str, timeout: float) -> dict[str, object]:
    """Handshake once with verification, like testssl.sh/sslyze basic checks."""
    deadline = time.monotonic() + timeout
    info: dict[str, object] = {"verified": False}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                info.update(_describe(tls, tls.getpeercert() or {}))
                info["verified"] = True
                return info
    except ssl.SSLCertVerificationError as exc:
        info["verify_code"] = getattr(exc, "verify_code", 0)
        info["verify_message"] = str(getattr(exc, "verify_message", "") or exc)[:160]
    except Exception as exc:
        info["error"] = exc.__class__.__name__
        return info
    timeout = min(timeout, max(0.0, deadline - time.monotonic()))
    if timeout < 0.3:
        return info
    try:  # unverified handshake only to describe the certificate that failed
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                info.update(_describe(tls, _decode_der(tls.getpeercert(binary_form=True))))
    except Exception:
        pass
    return info


def _describe(tls: ssl.SSLSocket, cert: dict) -> dict[str, object]:
    cipher = tls.cipher() or ("", "", 0)
    out: dict[str, object] = {"protocol": tls.version() or "", "cipher": cipher[0], "bits": cipher[2]}
    out.update(_cert_fields(cert))
    return out


def _decode_der(der: bytes | None) -> dict:
    if not der:
        return {}
    path = ""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
            handle.write(pem)
            path = handle.name
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _name(parts: object) -> str:
    try:
        for rdn in parts or ():
            for key, value in rdn:
                if key == "commonName":
                    return str(value)
        for rdn in parts or ():
            for key, value in rdn:
                if key == "organizationName":
                    return str(value)
    except Exception:
        pass
    return ""


def _cert_fields(cert: dict) -> dict[str, object]:
    if not cert:
        return {}
    out: dict[str, object] = {
        "subject": _name(cert.get("subject")),
        "issuer": _name(cert.get("issuer")),
        "san": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
    }
    not_after = cert.get("notAfter")
    if not_after:
        try:
            out["days_left"] = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
            out["not_after"] = not_after
        except Exception:
            pass
    out["self_signed"] = bool(cert.get("subject")) and cert.get("subject") == cert.get("issuer")
    return out


def _san_matches(host: str, names: list[str]) -> bool:
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and host.endswith(name[1:]) and host.count(".") == name.count("."):
            return True
    return False


_WEAK_CIPHER = re.compile(r"(RC4|DES|NULL|EXPORT|anon|MD5)", re.I)
_OLD_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}

_NO_TLS = BaselineFinding(
    "OS-TLS-00",
    "high",
    "HTTPS is not available",
    "Port 443 is closed; the site is served over plain HTTP only.",
    "Serve the site over HTTPS with a valid certificate and redirect HTTP to HTTPS.",
    "A02:2021",
    "CWE-319",
    "Mozilla HTTP Observatory redirection test; testssl.sh basic check",
)


def tls_findings(info: dict[str, object], host: str) -> list[BaselineFinding]:
    found: list[BaselineFinding] = []
    if info.get("error") and not info.get("verify_code"):
        found.append(
            BaselineFinding(
                "OS-TLS-01",
                "medium",
                "TLS handshake failed",
                f"Handshake on 443 failed ({info['error']}).",
                "Check the TLS listener and certificate on port 443.",
                "A02:2021",
                "CWE-295",
                "testssl.sh / sslyze basic handshake check",
            )
        )
        return found
    code = int(info.get("verify_code") or 0)
    if code:
        self_signed = code in (18, 19) or bool(info.get("self_signed"))
        mismatch = code == 62 or "hostname" in str(info.get("verify_message", "")).lower()
        if self_signed:
            title, cwe = "Self-signed certificate", "CWE-295"
        elif mismatch:
            title, cwe = "Certificate does not match the host name", "CWE-297"
        elif code == 10:
            title, cwe = "Certificate has expired", "CWE-298"
        else:
            title, cwe = "Certificate does not verify", "CWE-295"
        found.append(
            BaselineFinding(
                "OS-TLS-02",
                "high",
                title,
                f"Verification failed: {info.get('verify_message', '')} (code {code}).",
                "Install a certificate from a public CA that covers this host name.",
                "A02:2021",
                cwe,
                "testssl.sh / sslyze certificate checks",
            )
        )
    protocol = str(info.get("protocol") or "")
    if protocol in _OLD_PROTOCOLS:
        found.append(
            BaselineFinding(
                "OS-TLS-03",
                "high",
                f"Deprecated protocol negotiated ({protocol})",
                f"The server negotiated {protocol} with a modern client.",
                "Disable TLS 1.0/1.1 and SSL; allow TLS 1.2 and 1.3 only.",
                "A02:2021",
                "CWE-327",
                "testssl.sh protocol check",
            )
        )
    cipher = str(info.get("cipher") or "")
    if cipher and _WEAK_CIPHER.search(cipher):
        found.append(
            BaselineFinding(
                "OS-TLS-04",
                "high",
                "Weak cipher negotiated",
                f"Negotiated cipher {cipher}.",
                "Remove RC4, DES/3DES, NULL, EXPORT, and anonymous suites.",
                "A02:2021",
                "CWE-327",
                "testssl.sh / sslyze cipher check",
            )
        )
    days = info.get("days_left")
    if isinstance(days, int) and days < 21 and code != 10:
        found.append(
            BaselineFinding(
                "OS-TLS-05",
                "high" if days < 7 else "medium",
                "Certificate expires soon",
                f"{max(days, 0)} days left (notAfter {info.get('not_after', '?')}).",
                "Renew the certificate and automate renewal (ACME).",
                "A02:2021",
                "CWE-298",
                "testssl.sh certificate expiry check",
            )
        )
    sans = info.get("san") or []
    if info.get("verified") and isinstance(sans, list) and sans and not _san_matches(host, sans):
        found.append(
            BaselineFinding(
                "OS-TLS-06",
                "medium",
                "Host name is not in the certificate SAN list",
                f"SAN has {len(sans)} names; {host} not listed.",
                "Issue a certificate whose SAN covers this host.",
                "A02:2021",
                "CWE-297",
                "sslyze certificate hostname check",
            )
        )
    return found


def _redirects_to_https(resp: _Response | None, host: str) -> bool:
    if resp is None or resp.status not in (301, 302, 303, 307, 308):
        return False
    parsed = urllib.parse.urlparse(resp.header("Location"))
    return parsed.scheme == "https" and (parsed.hostname or host).lower() == host


def redirect_findings(resp: _Response | None, host: str) -> list[BaselineFinding]:
    if resp is None or _redirects_to_https(resp, host):
        return []
    status = resp.status
    return [
        BaselineFinding(
            "OS-TLS-07",
            "medium",
            "HTTP does not redirect to HTTPS",
            f"GET http://{host}/ returned HTTP {status} without an https:// Location on the same host.",
            "Answer plain HTTP with a 301 to the https:// URL on the same host.",
            "A02:2021",
            "CWE-319",
            "Mozilla HTTP Observatory redirection test",
        )
    ]


# ----------------------------------------------------------------------- headers


def _f(fid, sev, title, evidence, fix, owasp, cwe, source) -> BaselineFinding:
    return BaselineFinding(fid, sev, title, evidence, fix, owasp, cwe, source)


def _hsts_max_age(value: str) -> int:
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value or "", re.I)
    return int(match.group(1)) if match else -1


def header_findings(resp: _Response, https: bool = True) -> list[BaselineFinding]:
    """ZAP passive header rules on the response to GET /."""
    found: list[BaselineFinding] = []
    hsts = resp.header("Strict-Transport-Security")
    if https:
        if not hsts:
            found.append(
                _f(
                    "OS-HDR-01", "medium", "Strict-Transport-Security header not set",
                    "No Strict-Transport-Security header on /.",
                    "Send Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload once every subdomain is HTTPS).",
                    "A05:2021", "CWE-319", "ZAP passive rule 10035 Strict-Transport-Security",
                )
            )
        else:
            age = _hsts_max_age(hsts)
            if age < 15768000:
                found.append(
                    _f(
                        "OS-HDR-02", "low", "HSTS max-age is shorter than 6 months",
                        f"Strict-Transport-Security: {hsts[:120]}",
                        "Raise max-age to at least 15768000 (6 months); 31536000 is common.",
                        "A05:2021", "CWE-319", "ZAP passive rule 10035 Strict-Transport-Security",
                    )
                )
            if "includesubdomains" not in hsts.lower():
                found.append(
                    _f(
                        "OS-HDR-03", "info", "HSTS without includeSubDomains",
                        f"Strict-Transport-Security: {hsts[:120]}",
                        "Add includeSubDomains once every subdomain serves HTTPS.",
                        "A05:2021", "CWE-319", "ZAP passive rule 10035 Strict-Transport-Security",
                    )
                )
    csp = resp.header("Content-Security-Policy")
    if not csp:
        found.append(
            _f(
                "OS-HDR-04", "medium", "Content-Security-Policy header not set",
                "No Content-Security-Policy header on /.",
                "Send Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none' (then allow only the script and API origins you use).",
                "A05:2021", "CWE-693", "ZAP passive rule 10038 Content Security Policy (CSP) Header Not Set",
            )
        )
    else:
        lowered = csp.lower()
        if "'unsafe-inline'" in lowered:
            found.append(
                _f(
                    "OS-HDR-05", "medium", "CSP allows 'unsafe-inline'",
                    "Content-Security-Policy contains 'unsafe-inline'.",
                    "Remove 'unsafe-inline'; use nonces or hashes for inline scripts and styles.",
                    "A05:2021", "CWE-693", "ZAP passive rule 10055 CSP",
                )
            )
        if "'unsafe-eval'" in lowered:
            found.append(
                _f(
                    "OS-HDR-06", "medium", "CSP allows 'unsafe-eval'",
                    "Content-Security-Policy contains 'unsafe-eval'.",
                    "Remove 'unsafe-eval' and avoid eval()/new Function().",
                    "A05:2021", "CWE-693", "ZAP passive rule 10055 CSP",
                )
            )
    xfo = resp.header("X-Frame-Options")
    if not xfo and "frame-ancestors" not in csp.lower():
        found.append(
            _f(
                "OS-HDR-07", "medium", "Missing anti-clickjacking header",
                "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
                "A05:2021", "CWE-1021", "ZAP passive rule 10020 Anti-clickjacking Header",
            )
        )
    if resp.header("X-Content-Type-Options").strip().lower() != "nosniff":
        found.append(
            _f(
                "OS-HDR-08", "low", "X-Content-Type-Options header missing",
                "X-Content-Type-Options is not nosniff.",
                "Send X-Content-Type-Options: nosniff.",
                "A05:2021", "CWE-693", "ZAP passive rule 10021 X-Content-Type-Options Header Missing",
            )
        )
    referrer = resp.header("Referrer-Policy").strip().lower()
    if not referrer:
        found.append(
            _f(
                "OS-HDR-09", "info", "Referrer-Policy header not set",
                "No Referrer-Policy header on /.",
                "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
                "A05:2021", "CWE-200", "Mozilla HTTP Observatory referrer-policy test",
            )
        )
    elif "unsafe-url" in referrer:
        found.append(
            _f(
                "OS-HDR-09", "low", "Referrer-Policy is unsafe-url",
                f"Referrer-Policy: {referrer[:80]}",
                "Use strict-origin-when-cross-origin or no-referrer.",
                "A05:2021", "CWE-200", "Mozilla HTTP Observatory referrer-policy test",
            )
        )
    if not resp.header("Permissions-Policy"):
        found.append(
            _f(
                "OS-HDR-10", "low", "Permissions-Policy header not set",
                "No Permissions-Policy header on /.",
                "Send Permissions-Policy: camera=(), microphone=(), geolocation=() (turn off what the site does not use).",
                "A05:2021", "CWE-693", "ZAP passive rule 10063 Permissions Policy Header Not Set",
            )
        )
    missing = [name for name in ("Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy") if not resp.header(name)]
    if missing:
        found.append(
            _f(
                "OS-HDR-11", "info", "Insufficient site isolation (COOP/CORP)",
                "Missing: " + ", ".join(missing) + ".",
                "Send Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin.",
                "A05:2021", "CWE-693", "ZAP passive rule 90004 Insufficient Site Isolation Against Spectre",
            )
        )
    server = resp.header("Server")
    if server and re.search(r"\d", server):
        found.append(
            _f(
                "OS-LEAK-01", "low", "Server header leaks version information",
                f"Server: {server[:80]}",
                "Strip the version from the Server header (or drop the header).",
                "A05:2021", "CWE-497",
                "ZAP passive rule 10036 Server Leaks Version Information via \"Server\" HTTP Response Header Field",
            )
        )
    powered = resp.header("X-Powered-By")
    if powered:
        found.append(
            _f(
                "OS-LEAK-02", "low", "X-Powered-By header leaks the framework",
                f"X-Powered-By: {powered[:80]}",
                "Remove X-Powered-By (Express: app.disable('x-powered-by')).",
                "A05:2021", "CWE-497",
                "ZAP passive rule 10037 Server Leaks Information via \"X-Powered-By\"",
            )
        )
    aspnet = resp.header("X-AspNet-Version") or resp.header("X-AspNetMvc-Version")
    if aspnet:
        found.append(
            _f(
                "OS-LEAK-03", "low", "X-AspNet-Version header leaks the runtime",
                f"X-AspNet-Version: {aspnet[:40]}",
                "Set enableVersionHeader=false in httpRuntime.",
                "A05:2021", "CWE-933", "ZAP passive rule 10061 X-AspNet-Version Response Header",
            )
        )
    origin = resp.header("Access-Control-Allow-Origin").strip()
    if origin == "*":
        creds = resp.header("Access-Control-Allow-Credentials").strip().lower() == "true"
        found.append(
            _f(
                "OS-CORS-01", "high" if creds else "low",
                "CORS allows any origin" + (" with credentials" if creds else ""),
                "Access-Control-Allow-Origin: *" + ("; Access-Control-Allow-Credentials: true" if creds else ""),
                "Replace Access-Control-Allow-Origin: * with your own origin, e.g. Access-Control-Allow-Origin: https://app.example.com; never pair * with credentials.",
                "A01:2021", "CWE-942", "ZAP passive rule 10098 Cross-Domain Misconfiguration",
            )
        )
    found.extend(cookie_findings(resp.all("Set-Cookie"), https=https))
    return found


def cookie_findings(cookies: list[str], https: bool = True) -> list[BaselineFinding]:
    """ZAP 10010 / 10011 / 10054. Evidence names the cookie, never its value."""
    found: list[BaselineFinding] = []
    for raw in cookies:
        name = raw.split("=", 1)[0].strip()[:40] or "(unnamed)"
        attrs = [part.strip().lower() for part in raw.split(";")[1:]]
        flags = {part.split("=", 1)[0] for part in attrs}
        if https and "secure" not in flags:
            found.append(
                _f(
                    "OS-COOKIE-01", "medium", f"Cookie {name} without Secure flag",
                    f"Set-Cookie: {name}=<redacted> (no Secure)",
                    "Add the Secure attribute to every cookie on an HTTPS site.",
                    "A02:2021", "CWE-614", "ZAP passive rule 10011 Cookie Without Secure Flag",
                )
            )
        if "httponly" not in flags:
            found.append(
                _f(
                    "OS-COOKIE-02", "low", f"Cookie {name} without HttpOnly flag",
                    f"Set-Cookie: {name}=<redacted> (no HttpOnly)",
                    "Add HttpOnly unless client script must read this cookie.",
                    "A05:2021", "CWE-1004", "ZAP passive rule 10010 Cookie No HttpOnly Flag",
                )
            )
        samesite = next((part.split("=", 1)[1] for part in attrs if part.startswith("samesite=")), "")
        if not samesite or samesite == "none":
            found.append(
                _f(
                    "OS-COOKIE-03", "low", f"Cookie {name} without SameSite",
                    f"Set-Cookie: {name}=<redacted> (SameSite {samesite or 'missing'})",
                    "Add SameSite=Lax (or Strict).",
                    "A01:2021", "CWE-1275", "ZAP passive rule 10054 Cookie without SameSite Attribute",
                )
            )
    return found


# --------------------------------------------------------------------- exposures


def _is_html(resp: _Response) -> bool:
    kind = resp.header("Content-Type").lower()
    head = resp.body[:200].lstrip().lower()
    return "text/html" in kind or head.startswith(b"<!doctype html") or head.startswith(b"<html")


def _json(resp: _Response) -> object:
    try:
        return json.loads(resp.body.decode("utf-8", "replace"))
    except Exception:
        return None


def _env_keys(text: str) -> list[str]:
    keys = []
    for line in text.splitlines():
        match = re.match(r"\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=", line)
        if match:
            keys.append(match.group(1))
    return keys


def exposure_finding(path: str, resp: _Response) -> BaselineFinding | None:
    """Flag only a 200 with plausible content. Evidence is redacted."""
    if resp is None or resp.status != 200 or not resp.body:
        return None
    body = resp.body
    text = body.decode("utf-8", "replace")
    html = _is_html(resp)
    if path == "/.git/HEAD":
        if text.startswith("ref:") or re.fullmatch(r"[0-9a-f]{40}\s*", text):
            return _f(
                "OS-EXP-01", "high", "Git metadata exposed (/.git/HEAD)",
                "/.git/HEAD returned a git ref (content redacted).",
                "Block /.git/ at the web server and deploy without the .git directory.",
                "A05:2021", "CWE-538", "ZAP rule 40035 Hidden File Finder (.git); nuclei http/exposures/configs/git-config (same exposure)",
            )
    elif path == "/.env":
        keys = [] if html else _env_keys(text)
        if keys:
            shown = ", ".join(f"{key}=<redacted>" for key in keys[:5])
            return _f(
                "OS-EXP-02", "critical", "Environment file exposed (/.env)",
                f"{len(keys)} variables, e.g. {shown}",
                "Remove .env from the web root, block dotfiles, and rotate every secret it held.",
                "A05:2021", "CWE-538", "ZAP passive rule 40034 .env Information Leak; nuclei http/vulnerabilities/generic/generic-env",
            )
    elif path == "/.DS_Store":
        if body[:8] == b"\x00\x00\x00\x01Bud1" or body[4:8] == b"Bud1":
            return _f(
                "OS-EXP-03", "low", "macOS .DS_Store file exposed",
                "/.DS_Store has the Bud1 signature (file names not listed).",
                "Delete .DS_Store from the deploy and block dotfiles.",
                "A05:2021", "CWE-538", "nuclei http/exposures/files/ds-store-file",
            )
    elif path == "/server-status":
        if "Apache Server Status" in text or "Server uptime" in text:
            return _f(
                "OS-EXP-04", "medium", "Apache server-status page exposed",
                "/server-status shows the Apache status page (content not copied).",
                "Restrict mod_status to localhost or remove it.",
                "A05:2021", "CWE-200", "nuclei http/misconfiguration/apache/apache-server-status",
            )
    elif path == "/phpinfo.php":
        version = recon.phpinfo_hit(body)
        if version is not None:
            return _f(
                "OS-EXP-09", "medium", "phpinfo() page exposed (/phpinfo.php)",
                "/phpinfo.php shows PHP configuration" + (f" (PHP {version})" if version else "") + "; content not copied.",
                "Delete phpinfo.php from the server; never deploy debug pages.",
                "A05:2021", "CWE-200", "nuclei http/exposures/configs/phpinfo-files",
            )
    elif path == "/actuator/env":
        if recon.springboot_env_hit(body, resp.header("Content-Type")):
            return _f(
                "OS-EXP-10", "high", "Spring Boot actuator env endpoint exposed",
                "/actuator/env returns the environment and property sources (values not copied).",
                "Set management.endpoints.web.exposure.include=health and put actuator behind auth.",
                "A05:2021", "CWE-215", "nuclei http/misconfiguration/springboot/springboot-env",
            )
    elif path == "/actuator/health":
        data = _json(resp)
        if isinstance(data, dict) and "status" in data:
            detailed = any(key in data for key in ("components", "details"))
            return _f(
                "OS-EXP-05", "low" if detailed else "info", "Spring Boot actuator health endpoint exposed",
                f"/actuator/health status {str(data.get('status'))[:20]}" + (" with component details" if detailed else ""),
                "Expose only what monitoring needs; set management.endpoint.health.show-details=never.",
                "A05:2021", "CWE-200", "nuclei http/misconfiguration/springboot/springboot-health",
            )
    elif path in ("/swagger.json", "/openapi.json", "/api-docs"):
        data = _json(resp)
        if isinstance(data, dict) and ("swagger" in data or "openapi" in data):
            paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
            return _f(
                "OS-EXP-06", "info", f"API description published ({path})",
                f"OpenAPI/Swagger document with {len(paths)} paths (paths not listed).",
                "Confirm the API description is meant to be public; otherwise require auth.",
                "A05:2021", "CWE-200", "nuclei http/exposures/apis/swagger-api; http/exposures/apis/openapi",
            )
    elif path == "/package.json":
        data = _json(resp)
        if isinstance(data, dict) and ("dependencies" in data or "devDependencies" in data or "scripts" in data):
            deps = len(data.get("dependencies") or {}) + len(data.get("devDependencies") or {})
            return _f(
                "OS-EXP-07", "medium", "package.json exposed",
                f"/package.json lists {deps} dependencies (names not copied).",
                "Do not serve the project root; serve the build output directory only.",
                "A05:2021", "CWE-538", "nuclei http/exposures/configs/package-json",
            )
    elif path == "/config.json":
        data = _json(resp)
        if isinstance(data, dict) and data:
            secretish = [key for key in data if re.search(r"(key|secret|token|pass|auth|dsn)", str(key), re.I)]
            return _f(
                "OS-EXP-08", "high" if secretish else "low", "config.json exposed",
                f"{len(data)} top-level keys" + (f"; secret-like key names: {', '.join(map(str, secretish[:5]))} (values redacted)" if secretish else " (values not copied)"),
                "Do not ship server config to the web root; keep secrets out of client config.",
                "A05:2021", "CWE-538", "nuclei http/exposures/configs (generic config.json)",
            )
    return None


# Paths whose real content is HTML, so an HTML HEAD answer is not a soft-404.
_HTML_PATHS = frozenset({"/server-status", "/phpinfo.php"})


def _probe_exposures(session: _Session, scheme: str) -> tuple[list[BaselineFinding], list[str]]:
    found: list[BaselineFinding] = []
    notes: list[str] = []
    seen = {"robots": False, "security": False, "sitemap": False}
    checked = 0
    soft = 0
    surface = session.report.surface
    for path in EXPOSURE_PATHS:
        if session.report.requests >= MAX_REQUESTS or session.remaining() < 1.0:
            notes.append(f"Exposure probes stopped after {checked} paths (request/time budget).")
            break
        head = session.request(scheme, "HEAD", path)
        checked += 1
        if head is None or head.status not in (200, 405, 501):
            continue
        if head.status == 200 and path not in _HTML_PATHS and "text/html" in head.header("Content-Type").lower():
            soft += 1  # soft-404: an HTML page where a file is expected, skip the GET
            continue
        if session.report.requests >= MAX_REQUESTS:
            break
        resp = session.request(scheme, "GET", path)
        if resp is None or resp.status != 200 or not resp.body:
            continue
        if path == "/robots.txt" and not _is_html(resp) and re.search(rb"(?im)^\s*(user-agent|disallow|allow|sitemap)\s*:", resp.body):
            seen["robots"] = True
            surface["robots_disallow"] = recon.robots_disallow(resp.body)
            continue
        if path == "/.well-known/security.txt" and not _is_html(resp) and re.search(rb"(?im)^\s*contact\s*:", resp.body):
            seen["security"] = True
            info = recon.security_txt(resp.body)
            surface["security_txt"] = info
            if not info.get("expires") or info.get("expired"):
                found.append(
                    _f(
                        "OS-INFO-02", "info", "security.txt has no valid Expires field",
                        "Expires: " + (str(info.get("expires")) + " (in the past)" if info.get("expires") else "missing"),
                        "Add Expires: <date under a year ahead> to security.txt (RFC 9116 section 2.5.5).",
                        "A05:2021", "CWE-1059", "nuclei http/miscellaneous/security-txt; RFC 9116",
                    )
                )
            continue
        if path == "/sitemap.xml" and (b"<urlset" in resp.body[:2000] or b"<sitemapindex" in resp.body[:2000]):
            seen["sitemap"] = True
            surface["sitemap_urls"] = resp.body.count(b"<loc>")
            continue
        finding = exposure_finding(path, resp)
        if finding:
            found.append(finding)
            if finding.id == "OS-EXP-06":
                surface.setdefault("api_docs", []).append(path)
    surface["paths_checked"] = checked
    notes.append(f"Exposure probes: {checked} of {len(EXPOSURE_PATHS)} paths checked, HEAD first, one GET only on 200"
                 + (f" ({soft} HTML soft-404s skipped)." if soft else "."))
    if checked == len(EXPOSURE_PATHS) and not seen["security"]:
        found.append(
            _f(
                "OS-INFO-01", "info", "No security.txt",
                "/.well-known/security.txt is missing or has no Contact field.",
                "Publish /.well-known/security.txt with Contact and Expires (RFC 9116).",
                "A05:2021", "CWE-1059", "nuclei http/miscellaneous/security-txt",
            )
        )
    return found, notes


# ------------------------------------------------------------------------- grade

# Mozilla HTTP Observatory-style modifiers (start at 100).
_MODIFIERS = {
    "OS-TLS-00": -20,
    "OS-TLS-02": -40,
    "OS-TLS-03": -20,
    "OS-TLS-04": -20,
    "OS-TLS-07": -20,
    "OS-HDR-01": -20,
    "OS-HDR-02": -10,
    "OS-HDR-04": -25,
    "OS-HDR-05": -20,
    "OS-HDR-06": -10,
    "OS-HDR-07": -20,
    "OS-HDR-08": -5,
    "OS-COOKIE-01": -20,
    "OS-COOKIE-02": -10,
    "OS-EXP-01": -40,
    "OS-EXP-02": -60,
    "OS-EXP-07": -20,
    "OS-EXP-08": -20,
    "OS-EXP-09": -20,
    "OS-EXP-10": -40,
    "OS-MIX-01": -20,
}
_BANDS = (
    (100, "A+"), (90, "A"), (85, "A-"), (80, "B+"), (70, "B"), (65, "B-"),
    (60, "C+"), (50, "C"), (45, "C-"), (40, "D+"), (30, "D"), (25, "D-"),
)


def letter(score: int) -> str:
    for floor, name in _BANDS:
        if score >= floor:
            return name
    return "F"


def grade(report: BaselineReport) -> tuple[int, str]:
    """Observatory-style: penalties per rule id once, bonuses only if score >= 90."""
    if report.refused:
        return 0, "-"
    if report.tcp and not any(report.tcp.values()):
        return 0, "F"
    score = 100
    ids = {item.id for item in report.findings}
    for fid in ids:
        score += _MODIFIERS.get(fid, 0)
    if any(item.id == "OS-HDR-09" and item.severity == "low" for item in report.findings):
        score -= 5
    # Observatory: ACAO * on public content is 0; universal access with credentials is -50.
    if any(item.id == "OS-CORS-01" and item.severity == "high" for item in report.findings):
        score -= 50
    if score >= 90:
        bonus = 0
        if "OS-HDR-01" not in ids and "OS-HDR-02" not in ids and report.tls.get("verified"):
            bonus += 5  # long HSTS, like Observatory's preload/long max-age credit
        if "OS-HDR-09" not in ids:
            bonus += 5
        if "OS-HDR-04" not in ids and "OS-HDR-05" not in ids and "OS-HDR-06" not in ids:
            bonus += 5
        score += bonus
    score = max(0, min(score, 135))
    return score, letter(score)


# ------------------------------------------------------------------------ format

_ORDER = {name: index for index, name in enumerate(SEVERITIES)}


def format_baseline(report: BaselineReport, detail: str = "full") -> str:
    """Chat Markdown. Starts with '**OffSec Agent: grade B (N/100)** for host'."""
    try:
        return _format(report, detail)
    except Exception as exc:
        return (f"**OffSec Agent: grade ?** for {getattr(report, 'host', '')}\n\n"
                f"The report could not be formatted ({exc.__class__.__name__}). Run the scan again.")


def _bottom_line(report: BaselineReport, counts: dict[str, int]) -> str:
    if counts["critical"]:
        return (f"This site exposes something an attacker can use today. "
                f"Fix the {counts['critical']} critical issue{'s' if counts['critical'] > 1 else ''} before anything else.")
    if counts["high"] or counts["medium"]:
        return "The site is reachable and has no critical exposure. It lacks some standard protections, so fix the items below."
    return "The site follows the standard web protections we check. No urgent action is needed."


CHECKED_BY = ("Checked by: OWASP ZAP baseline rules, Mozilla Observatory scoring, nuclei exposure templates, "
              "DNS email posture")


def _deep_scan_host(host: str) -> str:
    try:
        from bluedesk.logic import deep_scan_host

        return deep_scan_host(host)
    except Exception:
        return ""


def upsell(host: str) -> str:
    """The paid ARTEX line, only for hosts the paid deep scan accepts."""
    if not _deep_scan_host(host):
        return ""
    return (f"Want an attacker's view beyond this passive baseline? The paid ARTEX autonomous pentest "
            f"(0.1 testnet FET) tests {host} end to end. Say: `deep scan {host} I am authorized to test this target`")


def _tls_line(report: BaselineReport) -> str:
    tls = report.tls
    if not (tls.get("protocol") or tls.get("verify_code") or tls.get("error")):
        return ""
    parts = []
    if tls.get("protocol"):
        parts.append(f"{tls.get('protocol')} {tls.get('cipher', '')}".strip())
    if tls.get("issuer"):
        parts.append(f"issuer {tls['issuer']}")
    if isinstance(tls.get("days_left"), int):
        parts.append(f"cert expires in {tls['days_left']} days")
    parts.append("verified" if tls.get("verified") else "NOT verified")
    if "http_redirect" in tls:
        parts.append("HTTP to HTTPS redirect " + ("yes" if tls["http_redirect"] else "no"))
    if report.surface.get("hsts_preload"):
        parts.append(f"HSTS preload {report.surface['hsts_preload']}")
    return "- TLS: " + ", ".join(parts)


def _email_line(report: BaselineReport) -> str:
    info = report.email if isinstance(report.email, dict) else {}
    if not info.get("known"):
        return ""
    parts = []
    if "spf" in info:
        parts.append(f"SPF {info.get('spf_all') or 'present'}" if info.get("spf") else "SPF none")
    if "dmarc" in info:
        policy = info.get("dmarc_p") or "missing"
        parts.append(f"DMARC p={policy}" if info.get("dmarc") else "DMARC none")
    if "mx" in info:
        parts.append(f"{len(info['mx'])} MX" if info["mx"] else "no MX")
    shown = f"{info.get('domain', '')}: " + ", ".join(parts)
    if recon.platform_suffix(report.host):
        shown += f" (platform subdomain; mail for your own domain is what matters)"
    return "- Email posture " + shown


def attack_surface(report: BaselineReport) -> list[str]:
    """Recon facts for the Details block. Paths from robots.txt are counted, not copied."""
    surface = report.surface
    lines = []
    open_ports = [str(port) for port, ok in sorted(report.tcp.items()) if ok]
    if report.tcp:
        lines.append("- Open ports: " + (", ".join(open_ports) or "none") + " (of 80, 443)")
    tech = surface.get("tech") or []
    if tech:
        lines.append("- Technology: " + "; ".join(str(item) for item in tech[:8]))
    tls = _tls_line(report)
    if tls:
        lines.append(tls)
    public = []
    if "robots_disallow" in surface:
        public.append(f"robots.txt with {len(surface['robots_disallow'])} Disallow paths (not copied here)")
    if "sitemap_urls" in surface:
        public.append(f"sitemap.xml with {surface['sitemap_urls']} URLs")
    if surface.get("api_docs"):
        public.append("API description at " + ", ".join(surface["api_docs"]))
    sec = surface.get("security_txt")
    if isinstance(sec, dict):
        public.append("security.txt with Contact" + (", Expires " + sec["expires"] if sec.get("expires") else ", no Expires"))
    if surface.get("paths_checked"):
        public.append(f"{surface['paths_checked']} sensitive paths probed")
    if public:
        lines.append("- Public files: " + "; ".join(public))
    email = _email_line(report)
    if email:
        lines.append(email)
    return lines


def _format(report: BaselineReport, detail: str) -> str:
    if report.refused:
        return (f"**OffSec Agent: refused** for `{report.host or '(none)'}`\n\n"
                f"We did not scan it, because it is {report.error}. We only scan hosts that the owner has authorized.")
    counts = report.counts()
    tally = ", ".join(f"{counts[name]} {name}" for name in SEVERITIES if counts[name])
    short = detail != "full"
    lines = [f"**OffSec Agent: grade {report.grade} ({report.score}/100)** for `{report.host}`", "",
             _bottom_line(report, counts)]
    ordered = sorted(report.findings, key=lambda item: (_ORDER.get(item.severity, 9), item.id))
    real = [item for item in ordered if item.severity != "info"]
    if real:
        lines += ["", f"**What we found** ({tally or 'no issues'})"]
        for item in real[: 3 if short else 6]:
            ev = f" {item.evidence.strip()}" if item.evidence and not short else ""
            lines.append(f"- {item.severity.capitalize()}: {item.title}.{ev} ({item.owasp}, {item.cwe})")
        lines += ["", "**What to do now**"]
        lines += [f"{i}. {item.remediation.strip()}" for i, item in enumerate(real[: 2 if short else 5], 1)]
    else:
        lines += ["", "**What to do now**", "1. No action needed. Re-run this baseline after each deploy."]
    if not short:
        details = ["Attack surface:"] + attack_surface(report)
        if len(real) > 6:
            details.append("- Also found: " + "; ".join(f"{i.title} ({i.severity})" for i in real[6:11]))
        info = [item for item in ordered if item.severity == "info"]
        if info:
            details.append("- Info: " + "; ".join(i.title for i in info[:4]))
        sources = sorted({item.source for item in real[:6] if item.source})
        if sources:
            details.append("- Rule sources: " + "; ".join(sources))
        details.extend(f"- Note: {note}" for note in report.notes[:2])
        dns = f", plus {report.dns_lookups} DNS-over-HTTPS lookups to dns.google" if report.dns_lookups else ""
        details.append(f"- Scope: {report.requests} HTTP requests in {report.elapsed}s{dns}. "
                       "GET/HEAD only. No exploit payloads, fuzzing or login attempts.")
        lines += ["", "**Details**"] + details
    if report.error:
        lines += ["", f"Note: {report.error}"]
    lines += ["", CHECKED_BY]
    paid = upsell(report.host)
    if paid:
        lines += ["", paid]
    return _fit("\n".join(lines))


_MAX_CHARS = 3400
_TRIM_ORDER = ("- Rule sources: ", "- Note: ", "- Also found: ", "- Info: ", "- Public files: ")


def _fit(text: str) -> str:
    """Keep replies under about 3,500 characters by dropping Details tail lines first."""
    for prefix in _TRIM_ORDER:
        if len(text) <= _MAX_CHARS:
            break
        text = "\n".join(line for line in text.split("\n") if not line.startswith(prefix))
    return text
