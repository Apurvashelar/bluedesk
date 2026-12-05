"""Passive web baseline: header rules, cookies, exposures, grade, refusal, and never-raises. No network."""

import json
import socket
import unittest
from unittest import mock

from bluedesk import offsec
from bluedesk.logic import reset_scan_limits, scan_target
from bluedesk.skills import web_baseline as wb
from bluedesk.skills.web_baseline import (
    BaselineReport,
    _Response,
    assess,
    cookie_findings,
    exposure_finding,
    format_baseline,
    grade,
    header_findings,
    letter,
    tls_findings,
)

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Content-Type", "text/html"),
]
TLS_OK = {
    "verified": True,
    "protocol": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "subject": "kyuto.apurvashelar.me",
    "issuer": "R11",
    "san": ["kyuto.apurvashelar.me"],
    "days_left": 60,
}
SPA = b"<!doctype html><html><body>app</body></html>"


def ids(findings):
    return {item.id for item in findings}


def fake_http(routes, calls=None):
    """routes: {(scheme, method, path): _Response}. Anything else is a 404 HTML page."""

    def _http(scheme, host, method, path, timeout):
        if calls is not None:
            calls.append((scheme, host, method, path))
        assert host in {"kyuto.apurvashelar.me", "kyuto-prod.onrender.com", "scanme.nmap.org"}, host
        assert timeout <= wb.OP_TIMEOUT
        resp = routes.get((scheme, method, path))
        if resp is not None:
            return resp
        if method == "HEAD":
            return _Response(404, [("Content-Type", "text/html")])
        return _Response(404, [("Content-Type", "text/html")], b"not found")

    return _http


class _NoNetwork(unittest.TestCase):
    def setUp(self):
        patches = [
            mock.patch.object(wb, "MIN_INTERVAL", 0.0),
            mock.patch.object(socket, "create_connection", side_effect=AssertionError("real socket")),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)


class HeaderRuleTest(_NoNetwork):
    def test_good_headers_have_no_header_findings(self):
        self.assertEqual(ids(header_findings(_Response(200, GOOD_HEADERS))), set())

    def test_each_missing_header_maps_to_its_rule(self):
        found = header_findings(_Response(200, [("Content-Type", "text/html")]))
        got = ids(found)
        for fid in ("OS-HDR-01", "OS-HDR-04", "OS-HDR-07", "OS-HDR-08", "OS-HDR-09", "OS-HDR-10", "OS-HDR-11"):
            self.assertIn(fid, got)
        hsts = next(item for item in found if item.id == "OS-HDR-01")
        self.assertIn("ZAP passive rule 10035 Strict-Transport-Security", hsts.source)
        self.assertEqual(hsts.cwe, "CWE-319")
        self.assertTrue(hsts.owasp.endswith(":2021"))
        self.assertIn("10038", next(item for item in found if item.id == "OS-HDR-04").source)
        self.assertIn("10020", next(item for item in found if item.id == "OS-HDR-07").source)

    def test_hsts_short_max_age_and_no_subdomains(self):
        headers = [h for h in GOOD_HEADERS if h[0] != "Strict-Transport-Security"]
        found = ids(header_findings(_Response(200, headers + [("Strict-Transport-Security", "max-age=300")])))
        self.assertIn("OS-HDR-02", found)
        self.assertIn("OS-HDR-03", found)

    def test_hsts_not_required_over_plain_http(self):
        self.assertNotIn("OS-HDR-01", ids(header_findings(_Response(200, []), https=False)))

    def test_csp_unsafe_inline_and_eval(self):
        headers = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"]
        headers.append(("Content-Security-Policy", "script-src 'self' 'unsafe-inline' 'unsafe-eval'"))
        found = ids(header_findings(_Response(200, headers)))
        self.assertIn("OS-HDR-05", found)
        self.assertIn("OS-HDR-06", found)
        self.assertIn("OS-HDR-07", found)  # no frame-ancestors and no XFO

    def test_x_frame_options_satisfies_clickjacking(self):
        headers = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"] + [("X-Frame-Options", "DENY")]
        self.assertNotIn("OS-HDR-07", ids(header_findings(_Response(200, headers))))

    def test_info_leak_headers(self):
        headers = GOOD_HEADERS + [
            ("Server", "nginx/1.18.0"),
            ("X-Powered-By", "Express"),
            ("X-AspNet-Version", "4.0.30319"),
        ]
        found = header_findings(_Response(200, headers))
        self.assertTrue({"OS-LEAK-01", "OS-LEAK-02", "OS-LEAK-03"} <= ids(found))
        self.assertNotIn("OS-LEAK-01", ids(header_findings(_Response(200, GOOD_HEADERS + [("Server", "cloudflare")]))))

    def test_cors_wildcard_with_credentials_is_high(self):
        found = header_findings(
            _Response(200, GOOD_HEADERS + [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")])
        )
        cors = next(item for item in found if item.id == "OS-CORS-01")
        self.assertEqual(cors.severity, "high")
        self.assertIn("10098", cors.source)
        plain = header_findings(_Response(200, GOOD_HEADERS + [("Access-Control-Allow-Origin", "*")]))
        self.assertEqual(next(item for item in plain if item.id == "OS-CORS-01").severity, "low")


class CookieTest(unittest.TestCase):
    def test_flags_and_redaction(self):
        found = cookie_findings(["session=SUPERSECRETVALUE; Path=/"])
        self.assertEqual(ids(found), {"OS-COOKIE-01", "OS-COOKIE-02", "OS-COOKIE-03"})
        self.assertTrue(all("SUPERSECRETVALUE" not in item.evidence for item in found))
        self.assertTrue(all("session=<redacted>" in item.evidence for item in found))

    def test_good_cookie(self):
        self.assertEqual(cookie_findings(["sid=abc; Secure; HttpOnly; SameSite=Lax"]), [])

    def test_samesite_none_is_flagged(self):
        self.assertEqual(ids(cookie_findings(["sid=abc; Secure; HttpOnly; SameSite=None"])), {"OS-COOKIE-03"})


class ExposureTest(unittest.TestCase):
    def test_env_is_flagged_and_values_redacted(self):
        body = b"DATABASE_URL=postgres://u:hunter2@db/x\nSTRIPE_KEY=sk_live_abc123\n# comment\n"
        finding = exposure_finding("/.env", _Response(200, [("Content-Type", "text/plain")], body))
        self.assertEqual(finding.severity, "critical")
        self.assertIn("DATABASE_URL=<redacted>", finding.evidence)
        self.assertNotIn("hunter2", finding.evidence)
        self.assertNotIn("sk_live", finding.evidence)

    def test_spa_fallback_is_not_a_finding(self):
        for path in ("/.env", "/.git/HEAD", "/package.json", "/config.json", "/swagger.json", "/.DS_Store"):
            self.assertIsNone(exposure_finding(path, _Response(200, [("Content-Type", "text/html")], SPA)), path)

    def test_git_head_and_404(self):
        hit = exposure_finding("/.git/HEAD", _Response(200, [], b"ref: refs/heads/main\n"))
        self.assertEqual(hit.id, "OS-EXP-01")
        self.assertNotIn("main", hit.evidence)
        self.assertIsNone(exposure_finding("/.git/HEAD", _Response(404, [], b"ref: refs/heads/main\n")))

    def test_config_json_lists_key_names_only(self):
        body = json.dumps({"apiKey": "AKIA-SECRET", "theme": "dark"}).encode()
        hit = exposure_finding("/config.json", _Response(200, [("Content-Type", "application/json")], body))
        self.assertEqual(hit.severity, "high")
        self.assertIn("apiKey", hit.evidence)
        self.assertNotIn("AKIA-SECRET", hit.evidence)

    def test_openapi_and_package_json(self):
        api = json.dumps({"openapi": "3.0.0", "paths": {"/a": {}, "/b": {}}}).encode()
        self.assertEqual(exposure_finding("/openapi.json", _Response(200, [], api)).id, "OS-EXP-06")
        pkg = json.dumps({"name": "x", "dependencies": {"left-pad": "1"}}).encode()
        hit = exposure_finding("/package.json", _Response(200, [], pkg))
        self.assertEqual(hit.id, "OS-EXP-07")
        self.assertNotIn("left-pad", hit.evidence)


class TlsTest(unittest.TestCase):
    def test_clean_tls(self):
        self.assertEqual(tls_findings(TLS_OK, "kyuto.apurvashelar.me"), [])

    def test_expiry_self_signed_old_protocol(self):
        soon = dict(TLS_OK, days_left=10)
        self.assertEqual(ids(tls_findings(soon, "kyuto.apurvashelar.me")), {"OS-TLS-05"})
        bad = {"verified": False, "verify_code": 18, "verify_message": "self-signed certificate", "protocol": "TLSv1"}
        found = tls_findings(bad, "kyuto.apurvashelar.me")
        self.assertIn("Self-signed certificate", [item.title for item in found])
        self.assertIn("OS-TLS-03", ids(found))

    def test_san_mismatch(self):
        other = dict(TLS_OK, san=["other.example"])
        self.assertIn("OS-TLS-06", ids(tls_findings(other, "kyuto.apurvashelar.me")))
        wildcard = dict(TLS_OK, san=["*.onrender.com"])
        self.assertEqual(tls_findings(wildcard, "kyuto-prod.onrender.com"), [])


class GradeTest(unittest.TestCase):
    def test_letter_bands(self):
        self.assertEqual(letter(105), "A+")
        self.assertEqual(letter(90), "A")
        self.assertEqual(letter(72), "B")
        self.assertEqual(letter(50), "C")
        self.assertEqual(letter(10), "F")

    def test_clean_site_is_a_plus(self):
        report = BaselineReport("kyuto.apurvashelar.me", tcp={80: True, 443: True}, tls=dict(TLS_OK))
        self.assertEqual(grade(report), (115, "A+"))

    def test_missing_csp_and_hsts_drops_grade(self):
        report = BaselineReport("kyuto.apurvashelar.me", tcp={80: True, 443: True}, tls=dict(TLS_OK))
        report.findings = header_findings(_Response(200, [("Content-Type", "text/html")]))
        score, mark = grade(report)
        self.assertEqual(score, 100 - 20 - 25 - 20 - 5)
        self.assertEqual(mark, "F" if score < 25 else letter(score))

    def test_cors_only_costs_points_with_credentials(self):
        base = dict(tcp={80: True, 443: True}, tls=dict(TLS_OK))
        public = BaselineReport("kyuto.apurvashelar.me", **base)
        public.findings = header_findings(_Response(200, GOOD_HEADERS + [("Access-Control-Allow-Origin", "*")]))
        creds = BaselineReport("kyuto.apurvashelar.me", **base)
        creds.findings = header_findings(
            _Response(200, GOOD_HEADERS + [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")])
        )
        self.assertEqual(grade(public)[1], "A+")
        self.assertEqual(grade(creds), (50, "C"))

    def test_closed_ports_are_f(self):
        self.assertEqual(grade(BaselineReport("x", tcp={80: False, 443: False}))[1], "F")


class AssessTest(_NoNetwork):
    def _patch(self, routes, calls=None, tcp=True, tls=None):
        for patch in (
            mock.patch.object(wb, "_tcp", return_value=tcp),
            mock.patch.object(wb, "_tls_info", return_value=dict(tls or TLS_OK)),
            mock.patch.object(wb, "_http", side_effect=fake_http(routes, calls)),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def test_full_run_on_kyuto(self):
        calls = []
        self._patch(
            {
                ("http", "GET", "/"): _Response(301, [("Location", "https://kyuto.apurvashelar.me/")]),
                ("https", "GET", "/"): _Response(200, GOOD_HEADERS + [("Set-Cookie", "sid=topsecret; Path=/")], SPA),
                ("https", "HEAD", "/.env"): _Response(200, [("Content-Type", "text/plain")]),
                ("https", "GET", "/.env"): _Response(200, [("Content-Type", "text/plain")], b"API_TOKEN=xyz987\n"),
                ("https", "HEAD", "/robots.txt"): _Response(200, []),
                ("https", "GET", "/robots.txt"): _Response(200, [("Content-Type", "text/plain")], b"User-agent: *\nDisallow: /admin\n"),
            },
            calls,
        )
        report = assess("https://kyuto.apurvashelar.me/")
        self.assertFalse(report.refused)
        got = ids(report.findings)
        self.assertIn("OS-EXP-02", got)
        self.assertIn("OS-COOKIE-01", got)
        self.assertIn("OS-INFO-01", got)
        self.assertLessEqual(report.requests, wb.MAX_REQUESTS)
        self.assertEqual(report.requests, len(calls))
        self.assertTrue(all(host == "kyuto.apurvashelar.me" for _s, host, _m, _p in calls))
        self.assertTrue(report.tls["http_redirect"])
        text = format_baseline(report)
        self.assertTrue(text.startswith(f"OffSec Agent: grade {report.grade} ("))
        self.assertIn("— kyuto.apurvashelar.me", text.splitlines()[0])
        self.assertIn("1 critical", text.splitlines()[0])
        self.assertNotIn("xyz987", text)
        self.assertNotIn("topsecret", text)
        self.assertNotIn("/admin", text)
        self.assertIn("ZAP passive rule", text)
        short = format_baseline(report, detail="short")
        self.assertLess(len(short), len(text))

    def test_request_cap_is_twenty(self):
        ok = _Response(200, [("Content-Type", "text/plain")], b"hello")
        routes = {("https", m, p): ok for p in wb.EXPOSURE_PATHS for m in ("HEAD", "GET")}
        routes[("https", "GET", "/")] = _Response(200, GOOD_HEADERS, SPA)
        calls = []
        self._patch(routes, calls)
        report = assess("kyuto-prod.onrender.com")
        self.assertEqual(len(calls), wb.MAX_REQUESTS)
        self.assertEqual(report.requests, wb.MAX_REQUESTS)

    def test_redirect_to_another_host_is_not_followed(self):
        calls = []
        self._patch(
            {
                ("http", "GET", "/"): _Response(301, [("Location", "https://kyuto.apurvashelar.me/")]),
                ("https", "GET", "/"): _Response(302, [("Location", "https://evil.example/login")]),
            },
            calls,
        )
        report = assess("kyuto.apurvashelar.me")
        self.assertFalse(any(path == "/login" for *_x, path in calls))
        self.assertTrue(any("leaves the allowlisted host" in note for note in report.notes))

    def test_scanme_is_header_only(self):
        calls = []
        self._patch({("https", "GET", "/"): _Response(200, GOOD_HEADERS, SPA)}, calls)
        report = assess("scanme.nmap.org")
        self.assertEqual({path for *_x, path in calls}, {"/"})
        self.assertTrue(all(method == "GET" for _s, _h, method, _p in calls))
        self.assertFalse(report.refused)

    def test_closed_ports_skip_http(self):
        calls = []
        self._patch({}, calls, tcp=False)
        report = assess("kyuto.apurvashelar.me")
        self.assertEqual(calls, [])
        self.assertEqual(report.grade, "F")

    def test_non_allowlisted_host_is_refused_even_when_called_directly(self):
        with mock.patch.object(wb, "_tcp") as tcp, mock.patch.object(wb, "_http") as http, mock.patch.object(
            wb, "_tls_info"
        ) as tls:
            for host in ("example.com", "evil.kyuto.apurvashelar.me", "", "127.0.0.1", "kyuto.apurvashelar.me.evil.com"):
                report = assess(host)
                self.assertTrue(report.refused, host)
                self.assertIn("refused", format_baseline(report))
        tcp.assert_not_called()
        http.assert_not_called()
        tls.assert_not_called()
        self.assertIn("not on the allowlist", offsec.OffSec().assess("example.com"))

    def test_never_raises(self):
        for patch in (
            mock.patch.object(wb, "_tcp", return_value=True),
            mock.patch.object(wb, "_tls_info", side_effect=RuntimeError("boom")),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        report = assess("kyuto.apurvashelar.me")
        self.assertIn("RuntimeError", report.error)
        self.assertTrue(format_baseline(report).startswith("OffSec Agent: grade "))
        self.assertTrue(format_baseline(None).startswith("OffSec Agent: grade ?"))

    def test_time_budget_stops_cleanly(self):
        clock = iter(range(0, 1000, 5))
        with mock.patch.object(wb.time, "monotonic", side_effect=lambda: float(next(clock))):
            self._patch({("https", "GET", "/"): _Response(200, GOOD_HEADERS, SPA)})
            report = assess("kyuto.apurvashelar.me", budget_s=15.0)
        self.assertTrue(any("budget" in note for note in report.notes))
        self.assertLessEqual(report.requests, wb.MAX_REQUESTS)

    def test_network_errors_become_none(self):
        with mock.patch.object(wb.http.client.HTTPSConnection, "request", side_effect=socket.timeout("slow")):
            self.assertIsNone(wb._http("https", "kyuto.apurvashelar.me", "GET", "/", 0.1))
        self.assertFalse(wb._tcp("kyuto.apurvashelar.me", 443, 0.1))  # create_connection is patched to fail


class WiringTest(_NoNetwork):
    def tearDown(self):
        reset_scan_limits()

    def test_scan_target_uses_the_baseline_when_tcp_connects(self):
        reset_scan_limits()
        fake = BaselineReport("kyuto.apurvashelar.me", grade="B", score=72, tcp={80: True, 443: True})
        with mock.patch("bluedesk.logic._connect", side_effect=lambda h, p: f"tcp {h}:{p} connected"), mock.patch.object(
            wb, "assess", return_value=fake
        ) as run:
            result = scan_target("kyuto.apurvashelar.me", "I am authorized to test this target")
        run.assert_called_once()
        self.assertEqual(run.call_args.args, ("kyuto.apurvashelar.me",))
        self.assertLessEqual(run.call_args.kwargs["budget_s"], 15.0)
        self.assertGreaterEqual(run.call_args.kwargs["budget_s"], 1.0)
        self.assertEqual(result.status, "completed")
        self.assertIn("grade B", result.summary)
        self.assertTrue(result.text.startswith("OffSec Agent: grade B (0 findings"))
        with mock.patch.object(offsec, "scan_target", return_value=result):
            text = offsec.OffSec().report("kyuto.apurvashelar.me", "I am authorized to test this target")
        self.assertTrue(text.startswith("OffSec Agent: grade B"))
        self.assertIn("Authorized testing only", text)

    def test_owner_owned_repo_still_opens_no_socket(self):
        reset_scan_limits()
        with mock.patch.object(wb, "assess") as run:
            result = scan_target("kyuto-prod", "I am authorized to test this target")
        run.assert_not_called()
        self.assertEqual(result.findings[0].type, "owner-owned")

    def test_offsec_assess_shares_the_rate_limit(self):
        reset_scan_limits()
        fake = BaselineReport("kyuto-prod.onrender.com", grade="A", score=95, tcp={443: True})
        with mock.patch.object(offsec, "_assess", return_value=fake) as run:
            first = offsec.OffSec().assess("kyuto-prod.onrender.com")
            second = offsec.OffSec().assess("kyuto-prod.onrender.com")
        self.assertTrue(first.startswith("OffSec Agent: grade A"))
        self.assertIn("Rate limit", second)
        self.assertEqual(run.call_count, 1)
        with mock.patch.object(wb, "_tcp") as tcp, mock.patch.object(wb, "_http") as http:
            third = scan_target("kyuto.apurvashelar.me", "I am authorized to test this target")
        self.assertEqual(third.status, "refused")
        tcp.assert_not_called()
        http.assert_not_called()

    def test_offsec_assess_formats(self):
        reset_scan_limits()
        fake = BaselineReport("kyuto-prod.onrender.com", grade="A", score=95, tcp={443: True})
        with mock.patch.object(offsec, "_assess", return_value=fake):
            self.assertTrue(offsec.OffSec().assess("kyuto-prod.onrender.com").startswith("OffSec Agent: grade A"))


if __name__ == "__main__":
    unittest.main()
