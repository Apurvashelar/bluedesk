"""OffSec day-one recon: exposures, email posture, mixed content, preload, fingerprint, report shape. No network."""

import json
import socket
import unittest
from unittest import mock

from bluedesk.skills import offsec_recon as recon
from bluedesk.skills import web_baseline as wb
from bluedesk.skills.web_baseline import BaselineReport, _Response, assess, exposure_finding, format_baseline, grade

from tests.test_web_baseline import GOOD_HEADERS, SPA, TLS_OK, fake_http


def doh_answer(rtype, *records, status=0):
    code = recon._TYPES[rtype]
    data = [f'"{r}"' if rtype == "TXT" else r for r in records]
    return {"Status": status, "Answer": [{"type": code, "data": item} for item in data]}


def fake_doh(table):
    """table: {(name, type): dns json or None}. Missing names are NXDOMAIN."""

    def _doh(name, rtype, timeout=recon.DOH_TIMEOUT):
        assert timeout <= recon.DOH_TIMEOUT
        return table.get((name, rtype), {"Status": 3})

    return _doh


class ExposureSignatureTest(unittest.TestCase):
    def test_phpinfo_needs_both_words(self):
        body = b'<html><title>phpinfo()</title><td>PHP Extension</td>>PHP Version </td><td class="v">8.1.2 </td>'
        hit = exposure_finding("/phpinfo.php", _Response(200, [("Content-Type", "text/html")], body))
        self.assertEqual(hit.id, "OS-EXP-09")
        self.assertIn("8.1.2", hit.evidence)
        self.assertIn("phpinfo-files", hit.source)
        self.assertIsNone(exposure_finding("/phpinfo.php", _Response(200, [("Content-Type", "text/html")], SPA)))
        self.assertIsNone(exposure_finding("/phpinfo.php", _Response(200, [], b"PHP Version only")))

    def test_springboot_env_needs_all_three_matchers(self):
        body = json.dumps({"activeProfiles": ["prod"], "propertySources": [{"server.port": 8080}]}).encode()
        hit = exposure_finding("/actuator/env", _Response(200, [("Content-Type", "application/vnd.spring-boot.actuator.v3+json")], body))
        self.assertEqual((hit.id, hit.severity), ("OS-EXP-10", "high"))
        self.assertNotIn("8080", hit.evidence)
        self.assertIsNone(exposure_finding("/actuator/env", _Response(200, [("Content-Type", "text/plain")], body)))
        self.assertIsNone(exposure_finding("/actuator/env", _Response(200, [("Content-Type", "application/json")], b'{"activeProfiles":[]}')))

    def test_env_cites_real_nuclei_template(self):
        hit = exposure_finding("/.env", _Response(200, [("Content-Type", "text/plain")], b"SECRET_KEY=x\n"))
        self.assertIn("generic-env", hit.source)

    def test_security_txt_and_robots(self):
        info = recon.security_txt(b"Contact: mailto:sec@x.test\nExpires: 2020-01-01T00:00:00.000Z\n")
        self.assertTrue(info["contact"])
        self.assertTrue(info["expired"])
        self.assertFalse(recon.security_txt(b"Contact: x\nExpires: 2999-01-01T00:00:00Z\n")["expired"])
        self.assertEqual(recon.robots_disallow(b"User-agent: *\nDisallow: /admin\nDisallow: /admin\nDisallow:\n"), ["/admin"])


class EmailPostureTest(unittest.TestCase):
    def test_registrable_domain(self):
        self.assertEqual(recon.registrable_domain("kyuto.apurvashelar.me"), "apurvashelar.me")
        self.assertEqual(recon.registrable_domain("kyuto-prod.onrender.com"), "kyuto-prod.onrender.com")
        self.assertEqual(recon.registrable_domain("a.b.example.co.uk"), "example.co.uk")

    def test_txt_chunks_are_joined_and_cname_ignored(self):
        data = {"Status": 0, "Answer": [{"type": 5, "data": "x.cdn."}, {"type": 16, "data": '"v=spf1 include:a" " -all"'}]}
        self.assertEqual(recon.answers(data, "TXT"), ["v=spf1 include:a -all"])
        self.assertIsNone(recon.answers(None, "TXT"))
        self.assertIsNone(recon.answers({"Status": 2}, "TXT"))  # SERVFAIL is unknown, not "no record"
        self.assertEqual(recon.answers({"Status": 3}, "TXT"), [])

    def test_missing_dmarc_and_spf_are_findings(self):
        info = recon.posture("example.test", [], [], ["10 mx.example.test."])
        found = {item[0]: item for item in recon.email_findings(info, "www.example.test")}
        self.assertEqual(found["OS-MAIL-02"][1], "medium")
        self.assertIn("p=reject", found["OS-MAIL-02"][4])
        self.assertIn("_dmarc.example.test", found["OS-MAIL-02"][4])
        self.assertEqual(found["OS-MAIL-01"][1], "medium")

    def test_spf_qualifiers_and_dmarc_policy(self):
        strong = recon.posture("ok.test", ["v=spf1 include:_spf.google.com -all"], ["v=DMARC1; p=reject; rua=mailto:d@ok.test"], ["1 mx."])
        self.assertEqual(strong["spf_all"], "-all")
        self.assertEqual(strong["dmarc_p"], "reject")
        self.assertEqual(recon.email_findings(strong, "ok.test"), [])
        soft = recon.posture("ok.test", ["v=spf1 ~all"], ["v=DMARC1; p=quarantine"], [])
        self.assertEqual(recon.email_findings(soft, "ok.test"), [])
        weak = recon.posture("w.test", ["v=spf1 +all"], ["v=DMARC1; p=none"], [])
        ids = {item[0]: item[1] for item in recon.email_findings(weak, "w.test")}
        self.assertEqual(ids["OS-MAIL-01"], "high")
        self.assertIn("OS-MAIL-02", ids)
        neutral = recon.posture("n.test", ["v=spf1 ?all"], None, None)
        self.assertEqual(recon.email_findings(neutral, "n.test")[0][2], "SPF does not reject other senders (?all)")

    def test_spf_redirect_is_delegated(self):
        info = recon.posture("r.test", ["v=spf1 redirect=_spf.google.com"], ["v=DMARC1; p=reject"], [])
        self.assertEqual(info["spf_all"], "redirect")
        self.assertEqual(recon.email_findings(info, "r.test"), [])

    def test_platform_subdomain_is_info_only(self):
        info = recon.posture("kyuto-prod.onrender.com", [], [], [])
        found = recon.email_findings(info, "kyuto-prod.onrender.com")
        self.assertEqual([(item[0], item[1]) for item in found], [("OS-MAIL-00", "info")])
        self.assertIn("custom domain", found[0][4])

    def test_failed_lookups_are_unknown_not_findings(self):
        info = recon.posture("x.test", None, None, None)
        self.assertFalse(info["known"])
        self.assertEqual(recon.email_findings(info, "x.test"), [])

    def test_lookup_email_runs_three_queries(self):
        table = {
            ("apurvashelar.me", "TXT"): doh_answer("TXT", "google-site-verification=abc"),
            ("_dmarc.apurvashelar.me", "TXT"): {"Status": 3},
            ("apurvashelar.me", "MX"): {"Status": 0},
        }
        with mock.patch.object(recon, "_doh", side_effect=fake_doh(table)) as doh:
            info = recon.lookup_email("apurvashelar.me", recon.time.monotonic() + 3)
        self.assertEqual(doh.call_count, 3)
        self.assertEqual((info["spf"], info["dmarc"], info["mx"]), ("", "", []))

    def test_doh_never_raises(self):
        with mock.patch.object(recon.urllib.request, "urlopen", side_effect=socket.timeout("slow")):
            self.assertIsNone(recon._doh("example.test", "TXT", 0.1))


class ResponseAnalysisTest(unittest.TestCase):
    def test_mixed_content(self):
        page = (b'<html><script src="http://cdn.test/a.js"></script><img src="http://img.test/x.png">'
                b'<!-- <script src="http://old.test/b.js"></script> --><script src="https://ok.test/c.js"></script>')
        active, passive = recon.mixed_content(page, https=True)
        self.assertEqual(active, ["http://cdn.test/a.js"])
        self.assertEqual(passive, ["http://img.test/x.png"])
        self.assertEqual([item[0] for item in recon.mixed_findings(page, True)], ["OS-MIX-01", "OS-MIX-02"])
        self.assertEqual(recon.mixed_findings(page, False), [])

    def test_hsts_preload_readiness(self):
        self.assertEqual(recon.hsts_preload("max-age=63072000; includeSubDomains; preload", True), (True, []))
        ready, missing = recon.hsts_preload("max-age=300", False)
        self.assertFalse(ready)
        self.assertEqual(len(missing), 4)
        self.assertEqual(recon.hsts_preload("", True), (False, ["no HSTS header"]))

    def test_fingerprint(self):
        headers = [("Server", "cloudflare"), ("CF-Ray", "1"), ("X-Powered-By", "Express"), ("Set-Cookie", "connect.sid=s; Path=/")]
        body = b'<html><script id="__NEXT_DATA__"></script><meta name="generator" content="WordPress 6.4">'
        tech = recon.fingerprint(headers, body)
        for name in ("Server: cloudflare", "X-Powered-By: Express", "Cloudflare", "Express (connect.sid)", "Next.js",
                     "Generator: WordPress 6.4"):
            self.assertIn(name, tech)
        self.assertTrue(all("=s" not in item for item in tech))


class AssessReportTest(unittest.TestCase):
    def setUp(self):
        patches = [
            mock.patch.object(wb, "MIN_INTERVAL", 0.0),
            mock.patch.object(socket, "create_connection", side_effect=AssertionError("real socket")),
            mock.patch.object(wb, "_tcp", return_value=True),
            mock.patch.object(wb, "_tls_info", return_value=dict(TLS_OK)),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def _run(self, routes, doh_table, host="kyuto.apurvashelar.me"):
        calls = []
        with mock.patch.object(wb, "_http", side_effect=fake_http(routes, calls)), mock.patch.object(
            recon, "_doh", side_effect=fake_doh(doh_table)
        ) as doh:
            report = assess(host)
        return report, calls, doh

    def test_pentest_style_report(self):
        bare = [("Content-Type", "text/html"), ("Server", "cloudflare"), ("X-Powered-By", "Express")]
        routes = {
            ("http", "GET", "/"): _Response(301, [("Location", "https://kyuto.apurvashelar.me/")]),
            ("https", "GET", "/"): _Response(200, bare, b'<!doctype html><script src="http://cdn.test/a.js"></script>'),
            ("https", "HEAD", "/robots.txt"): _Response(200, [("Content-Type", "text/plain")]),
            ("https", "GET", "/robots.txt"): _Response(200, [("Content-Type", "text/plain")], b"User-agent: *\nDisallow: /admin\n"),
        }
        report, calls, doh = self._run(routes, {("apurvashelar.me", "MX"): doh_answer("MX", "10 mx.test.")})
        self.assertEqual(doh.call_count, 3)
        self.assertTrue(all(host == "kyuto.apurvashelar.me" for _s, host, _m, _p in calls))
        self.assertEqual(report.requests, len(calls))
        self.assertLessEqual(report.requests, 25)
        self.assertEqual(report.surface["robots_disallow"], ["/admin"])
        got = {item.id for item in report.findings}
        self.assertTrue({"OS-MIX-01", "OS-MAIL-01", "OS-MAIL-02", "OS-HDR-01", "OS-HDR-04"} <= got)
        text = format_baseline(report)
        self.assertLess(len(text), 3500)
        self.assertNotIn("/admin", text)
        for needle in ("**What we found**", "**What to do now**", "**Details**", "Attack surface:", "X-Powered-By: Express",
                       "HSTS preload not ready", "DMARC none", "CWE-290", "A05:2021",
                       "Send Strict-Transport-Security: max-age=31536000; includeSubDomains",
                       "Checked by: OWASP ZAP baseline rules, Mozilla Observatory scoring, nuclei exposure templates, DNS email posture",
                       "deep scan kyuto.apurvashelar.me I am authorized to test this target", "3 DNS-over-HTTPS lookups"):
            self.assertIn(needle, text)
        self.assertNotIn("—", text)
        found = text.split("**What we found**")[1].split("**What to do now**")[0]
        severities = [line.split(":")[0][2:] for line in found.splitlines() if line.startswith("- ")]
        order = ["Critical", "High", "Medium", "Low"]
        self.assertEqual(severities, sorted(severities, key=order.index))

    def test_email_findings_do_not_change_the_grade(self):
        routes = {("https", "GET", "/"): _Response(200, GOOD_HEADERS, SPA)}
        report, _calls, _doh = self._run(routes, {})
        self.assertIn("OS-MAIL-02", {item.id for item in report.findings})
        without = BaselineReport(report.host, tcp=report.tcp, tls=report.tls,
                                 findings=[f for f in report.findings if not f.id.startswith("OS-MAIL")])
        self.assertEqual(grade(report), grade(without))

    def test_dns_failure_is_a_note(self):
        routes = {("https", "GET", "/"): _Response(200, GOOD_HEADERS, SPA)}
        with mock.patch.object(wb, "_http", side_effect=fake_http(routes)), mock.patch.object(recon, "_doh", return_value=None):
            report = assess("kyuto.apurvashelar.me")
        self.assertFalse(any(item.id.startswith("OS-MAIL") for item in report.findings))
        self.assertTrue(any("Email posture unknown" in note for note in report.notes))

    def test_soft_404_html_skips_get(self):
        html = _Response(200, [("Content-Type", "text/html")])
        routes = {("https", "HEAD", path): html for path in wb.EXPOSURE_PATHS}
        routes[("https", "GET", "/")] = _Response(200, GOOD_HEADERS, SPA)
        report, calls, _doh = self._run(routes, {})
        gets = {path for _s, _h, method, path in calls if method == "GET"}
        self.assertEqual(gets - {"/"}, {"/server-status", "/phpinfo.php"})
        self.assertEqual(report.surface["paths_checked"], len(wb.EXPOSURE_PATHS))

    def test_scanme_skips_dns(self):
        routes = {("https", "GET", "/"): _Response(200, GOOD_HEADERS, SPA)}
        report, _calls, doh = self._run(routes, {}, host="scanme.nmap.org")
        doh.assert_not_called()
        self.assertEqual(report.dns_lookups, 0)
        self.assertNotIn("deep scan", format_baseline(report))  # ARTEX does not accept scanme

    def test_worst_case_stays_under_limit(self):
        plain = [("Content-Type", "text/plain")]
        js = [("Content-Type", "application/json")]
        bodies = {
            "/.git/HEAD": (plain, b"ref: refs/heads/main\n"),
            "/.env": (plain, b"DB_PASSWORD=a\nAPI_KEY=b\nSECRET=c\n"),
            "/.DS_Store": (plain, b"\x00\x00\x00\x01Bud1rest"),
            "/server-status": ([("Content-Type", "text/html")], b"<html>Apache Server Status Server uptime</html>"),
            "/phpinfo.php": ([("Content-Type", "text/html")], b"<html>PHP Extension PHP Version</html>"),
            "/actuator/env": (js, b'{"activeProfiles":[],"server.port":1}'),
            "/package.json": (js, b'{"dependencies":{"a":"1"}}'),
            "/config.json": (js, b'{"secretToken":"x"}'),
            "/openapi.json": (js, b'{"openapi":"3.0.0","paths":{}}'),
        }
        routes = {}
        for path, (headers, body) in bodies.items():
            routes[("https", "HEAD", path)] = _Response(200, headers)
            routes[("https", "GET", path)] = _Response(200, headers, body)
        cookies = [("Set-Cookie", f"c{i}=v; Path=/") for i in range(4)]
        page = b'<!doctype html><script src="http://a.test/x.js"></script><img src="http://b.test/y.png">'
        routes[("https", "GET", "/")] = _Response(200, [("Content-Type", "text/html"), ("Server", "Apache/2.4.1"),
                                                        ("X-Powered-By", "PHP/8"), ("Access-Control-Allow-Origin", "*")] + cookies, page)
        report, _calls, _doh = self._run(routes, {("apurvashelar.me", "TXT"): doh_answer("TXT", "v=spf1 +all")})
        text = format_baseline(report)
        self.assertGreater(len(report.findings), 20)
        self.assertLess(len(text), 3500)
        for needle in ("**What we found**", "Critical", "Checked by:", "deep scan kyuto.apurvashelar.me"):
            self.assertIn(needle, text)

    def test_refusal_has_no_upsell(self):
        text = format_baseline(assess("example.com"))
        self.assertIn("refused", text)
        self.assertNotIn("deep scan", text)


if __name__ == "__main__":
    unittest.main()
