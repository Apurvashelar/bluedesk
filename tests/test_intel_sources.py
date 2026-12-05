"""Multi-source IOC enrichment: adapters, budget, rate limit, cache, classify, aggregation. No real network."""

import base64
import json
import os
import threading
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

from bluedesk.skills import intel_sources as src
from bluedesk.skills.intel_sources import (
    IntelReport,
    SourceResult,
    classify_ioc,
    configured_providers,
    enrich_lines,
    enrich_many,
    enrich_one,
    format_intel,
)

_ALL_KEYS = {
    "VIRUSTOTAL_API_KEY": "vt",
    "URLSCAN_API_KEY": "us",
    "ABUSEIPDB_API_KEY": "ab",
    "OTX_API_KEY": "otx",
    "ABUSECH_AUTH_KEY": "ach",
    "GOOGLE_SAFE_BROWSING_KEY": "gsb",
}
_NO_KEYS = {name: "" for name in _ALL_KEYS}


class _Body:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _http_error(code):
    return urllib.error.HTTPError("https://x", code, "err", {}, None)


class _Router:
    """Fake urlopen: routes by URL substring. A value may be a dict, an exception, or a callable."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        self._lock = threading.Lock()

    def __call__(self, request, timeout=None):
        url = request.full_url
        with self._lock:
            self.calls.append(request)
        for needle, value in self.routes.items():
            if needle in url:
                if callable(value) and not isinstance(value, dict):
                    value = value(request)
                if isinstance(value, BaseException):
                    raise value
                return _Body(value)
        raise urllib.error.URLError("no route")

    def hosts(self):
        return [request.full_url for request in self.calls]


def _vt_stats(malicious, total=94, suspicious=0):
    stats = {"malicious": malicious, "suspicious": suspicious, "harmless": total - malicious - suspicious, "undetected": 0}
    return {"data": {"id": "abc123", "attributes": {"last_analysis_stats": stats}}}


def _only(report, provider):
    return next(r for r in report.results if r.provider == provider)


class _Base(unittest.TestCase):
    keys = _ALL_KEYS

    def setUp(self):
        src._reset_state()
        env = mock.patch.dict(os.environ, dict(self.keys, BLUEDESK_OFFLINE="0"))
        env.start()
        self.addCleanup(env.stop)

    def route(self, routes):
        router = _Router(routes)
        patcher = mock.patch("urllib.request.urlopen", side_effect=router)
        patcher.start()
        self.addCleanup(patcher.stop)
        return router


class ClassifyTest(unittest.TestCase):
    def test_every_kind(self):
        cases = {
            "hxxps://evil[.]example[.]com/login": ("url", "https://evil.example.com/login"),
            "HXXP://Evil(.)com/a": ("url", "http://evil.com/a"),
            "evil.com/path": ("url", "http://evil.com/path"),
            "evil[dot]example": ("domain", "evil.example"),
            "Sub.Example.COM.": ("domain", "sub.example.com"),
            "8.8.8[.]8": ("ipv4", "8.8.8.8"),
            "2001:db8::1": ("ipv6", "2001:db8::1"),
            "[2001:db8::1]": ("ipv6", "2001:db8::1"),
            "A" * 64: ("sha256", "a" * 64),
            "b" * 40: ("sha1", "b" * 40),
            "c" * 32: ("md5", "c" * 32),
            "debug@4.4.2": ("npm", "debug@4.4.2"),
            "npm:@scope/pkg@1.2.3": ("npm", "@scope/pkg@1.2.3"),
            "requests==2.19.0": ("pypi", "requests==2.19.0"),
            "pypi:Django@1.0": ("pypi", "django==1.0"),
            "bob[@]phish[.]example": ("email", "bob@phish.example"),
            "alice@example.com": ("email", "alice@example.com"),
            "not an ioc": ("unknown", "not an ioc"),
            "": ("unknown", ""),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(classify_ioc(raw), expected)

    def test_package_wins_over_email(self):
        self.assertEqual(classify_ioc("chalk@5.6.1")[0], "npm")


class VirusTotalTest(_Base):
    def test_url_hit_uses_base64url_id_and_header(self):
        router = self.route({"virustotal.com": _vt_stats(14), "urlscan.io": {"results": []}})
        report = enrich_one("https://bad.example/x")
        vt = _only(report, "VirusTotal")
        self.assertEqual((vt.status, vt.severity, vt.called), ("hit", 3, True))
        self.assertEqual(vt.detail, "14/94 engines malicious")
        self.assertEqual(vt.link, "https://www.virustotal.com/gui/url/abc123")
        request = next(r for r in router.calls if "virustotal" in r.full_url)
        expected = base64.urlsafe_b64encode(b"https://bad.example/x").decode().rstrip("=")
        self.assertTrue(request.full_url.endswith("/urls/" + expected))
        self.assertEqual(request.get_header("X-apikey"), "vt")
        self.assertEqual(report.verdict, "malicious")

    def test_low_count_is_suspicious_and_zero_is_clean(self):
        self.route({"virustotal.com": _vt_stats(2), "otx": {"pulse_info": {"count": 0}}})
        self.assertEqual(_only(enrich_one("1.1.1.1"), "VirusTotal").severity, 2)
        src._reset_state()
        self.route({"virustotal.com": _vt_stats(0), "otx": {"pulse_info": {"count": 0}}})
        vt = _only(enrich_one("9.9.9.9"), "VirusTotal")
        self.assertEqual((vt.status, vt.severity), ("clean", 0))

    def test_404_is_not_seen_not_error(self):
        self.route({"virustotal.com": _http_error(404)})
        vt = _only(enrich_one("d" * 64), "VirusTotal")
        self.assertEqual(vt.status, "not_seen")

    def test_error_path(self):
        self.route({"virustotal.com": _http_error(500)})
        vt = _only(enrich_one("e" * 64), "VirusTotal")
        self.assertEqual((vt.status, vt.detail, vt.called), ("error", "HTTP 500", True))


class AdapterTest(_Base):
    def test_urlscan_hit_clean_not_seen(self):
        scan = {"total": 3, "results": [{"_id": "u-1", "verdicts": {"overall": {"malicious": True}}}]}
        router = self.route({"urlscan.io": scan})
        result = _only(enrich_one("bad.example"), "urlscan.io")
        self.assertEqual((result.status, result.severity, result.link), ("hit", 2, "https://urlscan.io/result/u-1/"))
        request = next(r for r in router.calls if "urlscan" in r.full_url)
        self.assertEqual(request.get_header("Api-key"), "us")
        src._reset_state()
        self.route({"urlscan.io": {"total": 2, "results": [{"_id": "u-2"}, {"_id": "u-3"}]}})
        self.assertEqual(_only(enrich_one("ok.example"), "urlscan.io").status, "clean")
        src._reset_state()
        self.route({"urlscan.io": {"total": 0, "results": []}})
        self.assertEqual(_only(enrich_one("new.example"), "urlscan.io").status, "not_seen")

    def test_urlscan_is_keyless(self):
        os.environ["URLSCAN_API_KEY"] = ""
        router = self.route({"urlscan.io": {"results": []}})
        result = _only(enrich_one("a.example"), "urlscan.io")
        self.assertTrue(result.called)
        request = next(r for r in router.calls if "urlscan" in r.full_url)
        self.assertIsNone(request.get_header("Api-key"))

    def test_abuseipdb(self):
        router = self.route({"abuseipdb": {"data": {"abuseConfidenceScore": 87, "totalReports": 120}}})
        result = _only(enrich_one("5.6.7.8"), "AbuseIPDB")
        self.assertEqual((result.status, result.severity), ("hit", 2))
        self.assertIn("87%", result.detail)
        self.assertEqual(next(r for r in router.calls if "abuseipdb" in r.full_url).get_header("Key"), "ab")
        src._reset_state()
        self.route({"abuseipdb": {"data": {"abuseConfidenceScore": 10, "totalReports": 2}}})
        self.assertEqual(_only(enrich_one("5.6.7.9"), "AbuseIPDB").status, "clean")
        src._reset_state()
        self.route({"abuseipdb": _http_error(401)})
        self.assertEqual(_only(enrich_one("5.6.7.10"), "AbuseIPDB").status, "error")

    def test_otx(self):
        router = self.route({"otx.alienvault.com": {"pulse_info": {"count": 4}}})
        result = _only(enrich_one("evil.example"), "AlienVault OTX")
        self.assertEqual((result.status, result.severity, result.detail), ("hit", 2, "4 OTX pulses"))
        request = next(r for r in router.calls if "otx" in r.full_url)
        self.assertIn("/indicators/domain/evil.example/general", request.full_url)
        self.assertEqual(request.get_header("X-otx-api-key"), "otx")
        src._reset_state()
        self.route({"otx.alienvault.com": {"pulse_info": {"count": 0}}})
        self.assertEqual(_only(enrich_one("fine.example"), "AlienVault OTX").status, "not_seen")
        src._reset_state()
        self.route({"otx.alienvault.com": urllib.error.URLError("down")})
        self.assertEqual(_only(enrich_one("x.example"), "AlienVault OTX").status, "error")

    def test_urlhaus_url_and_host(self):
        router = self.route({"urlhaus-api": {"query_status": "ok", "threat": "malware_download", "url_status": "online",
                                             "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"}})
        result = _only(enrich_one("http://bad.example/a.exe"), "URLhaus")
        self.assertEqual((result.status, result.severity), ("hit", 3))
        request = next(r for r in router.calls if "urlhaus" in r.full_url)
        self.assertTrue(request.full_url.endswith("/v1/url/"))
        self.assertEqual(request.get_header("Auth-key"), "ach")
        src._reset_state()
        self.route({"urlhaus-api": {"query_status": "no_results"}})
        self.assertEqual(_only(enrich_one("clean.example"), "URLhaus").status, "not_seen")
        src._reset_state()
        self.route({"urlhaus-api": {"query_status": "ok", "url_count": 2,
                                    "urls": [{"url_status": "offline"}, {"url_status": "offline"}]}})
        self.assertEqual(_only(enrich_one("old.example"), "URLhaus").severity, 2)

    def test_threatfox(self):
        self.route({"threatfox-api": {"query_status": "ok", "data": [
            {"id": 42, "malware_printable": "Cobalt Strike", "threat_type": "botnet_cc"}]}})
        result = _only(enrich_one("6.6.6.6"), "ThreatFox")
        self.assertEqual((result.status, result.severity, result.link),
                         ("hit", 3, "https://threatfox.abuse.ch/ioc/42/"))
        src._reset_state()
        self.route({"threatfox-api": {"query_status": "no_result"}})
        self.assertEqual(_only(enrich_one("6.6.6.7"), "ThreatFox").status, "not_seen")
        src._reset_state()
        self.route({"threatfox-api": {"query_status": "illegal_search_term"}})
        self.assertEqual(_only(enrich_one("6.6.6.8"), "ThreatFox").status, "error")

    def test_malwarebazaar(self):
        sha = "f" * 64
        self.route({"mb-api": {"query_status": "ok", "data": [{"sha256_hash": sha, "signature": "AgentTesla",
                                                               "file_type": "exe"}]}})
        result = _only(enrich_one(sha), "MalwareBazaar")
        self.assertEqual((result.status, result.link), ("hit", f"https://bazaar.abuse.ch/sample/{sha}/"))
        src._reset_state()
        self.route({"mb-api": {"query_status": "hash_not_found"}})
        self.assertEqual(_only(enrich_one(sha), "MalwareBazaar").status, "not_seen")

    def test_safe_browsing(self):
        router = self.route({"safebrowsing": {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}})
        result = _only(enrich_one("http://phish.example/"), "Google Safe Browsing")
        self.assertEqual((result.status, result.severity), ("hit", 3))
        self.assertIn("SOCIAL_ENGINEERING", result.detail)
        body = json.loads(next(r for r in router.calls if "safebrowsing" in r.full_url).data.decode())
        self.assertEqual(body["threatInfo"]["threatEntries"], [{"url": "http://phish.example/"}])
        src._reset_state()
        self.route({"safebrowsing": {}})
        self.assertEqual(_only(enrich_one("http://fine.example/"), "Google Safe Browsing").status, "clean")
        src._reset_state()
        self.route({"safebrowsing": _http_error(400)})
        result = _only(enrich_one("http://x.example/"), "Google Safe Browsing")
        self.assertEqual(result.status, "error")
        self.assertNotIn("gsb", result.detail)

    def test_osv_pypi_and_clean(self):
        router = self.route({"api.osv.dev": {"vulns": [{"id": "PYSEC-2018-28", "aliases": ["GHSA-x84v-xcm2-53pg"]}]}})
        report = enrich_one("requests==2.19.0")
        result = _only(report, "OSV.dev")
        self.assertEqual((result.status, result.severity), ("hit", 2))
        self.assertEqual(report.verdict, "suspicious")
        body = json.loads(router.calls[0].data.decode())
        self.assertEqual(body["package"], {"name": "requests", "ecosystem": "PyPI"})
        src._reset_state()
        self.route({"api.osv.dev": {}})
        report = enrich_one("left-pad@1.3.0")
        self.assertEqual((_only(report, "OSV.dev").status, report.verdict), ("clean", "clean"))

    def test_osv_mal_is_malicious(self):
        self.route({"api.osv.dev": {"vulns": [{"id": "MAL-2025-1", "summary": "Malicious code in x"}]}})
        report = enrich_one("x-evil@1.0.0")
        self.assertEqual((_only(report, "OSV.dev").severity, report.verdict), (3, "malicious"))

    def test_rdap_new_and_old(self):
        fresh = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        router = self.route({"rdap.org": {"events": [{"eventAction": "registration", "eventDate": fresh}]}})
        report = enrich_one("http://login.fresh-domain.example/x")
        rdap = _only(report, "RDAP")
        self.assertEqual((rdap.status, rdap.severity), ("hit", 2))
        self.assertIn("newly registered", rdap.detail)
        self.assertTrue(any(r.full_url == "https://rdap.org/domain/fresh-domain.example" for r in router.calls))
        src._reset_state()
        self.route({"rdap.org": {"events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}]}})
        self.assertEqual(_only(enrich_one("example.com"), "RDAP").status, "clean")
        src._reset_state()
        self.route({"rdap.org": _http_error(404)})
        self.assertEqual(_only(enrich_one("nope.example"), "RDAP").status, "not_seen")

    def test_rdap_skipped_for_ip_url(self):
        self.route({})
        report = enrich_one("http://1.2.3.4/x")
        self.assertFalse(any(r.provider == "RDAP" for r in report.results))


_ADAPTER_TABLE = (
    # provider, IOC it applies to, URL substring it calls
    ("VirusTotal", "f" * 64, "virustotal.com"),
    ("urlscan.io", "err.example", "urlscan.io"),
    ("AbuseIPDB", "7.7.7.7", "abuseipdb"),
    ("AlienVault OTX", "err.example", "otx.alienvault.com"),
    ("URLhaus", "http://err.example/x", "urlhaus-api"),
    ("ThreatFox", "7.7.7.7", "threatfox-api"),
    ("MalwareBazaar", "f" * 64, "mb-api"),
    ("Google Safe Browsing", "http://err.example/x", "safebrowsing"),
    ("OSV.dev", "pkg@1.0.0", "api.osv.dev"),
    ("RDAP", "err.example", "rdap.org"),
)


class AdapterTableTest(_Base):
    def test_every_adapter_error_path(self):
        for provider, ioc, needle in _ADAPTER_TABLE:
            with self.subTest(provider=provider):
                src._reset_state()
                self.route({needle: _http_error(500)})
                result = _only(enrich_one(ioc), provider)
                self.assertEqual((result.status, result.called), ("error", True))

    def test_threatfox_ip_uses_wildcard_search(self):
        router = self.route({"threatfox-api": {"query_status": "no_result"}})
        enrich_one("7.7.7.7")
        body = json.loads(next(r for r in router.calls if "threatfox" in r.full_url).data.decode())
        self.assertFalse(body["exact_match"])


class NoKeyTest(_Base):
    keys = _NO_KEYS

    def test_every_keyed_provider_no_key(self):
        keyed = [row for row in _ADAPTER_TABLE if row[0] not in ("urlscan.io", "OSV.dev", "RDAP")]
        for provider, ioc, needle in keyed:
            with self.subTest(provider=provider):
                src._reset_state()
                router = self.route({"urlscan.io": {"results": []}, "rdap.org": _http_error(404)})
                report = enrich_one(ioc)
                result = _only(report, provider)
                self.assertEqual((result.status, result.called), ("no_key", False))
                self.assertFalse(any(needle in url for url in router.hosts()))
                consulted = next(line for line in format_intel(report).splitlines()
                                 if line.startswith("Checked by:"))
                self.assertNotIn(provider, consulted)

    def test_no_key_providers_are_not_called_or_consulted(self):
        router = self.route({"urlscan.io": {"results": []}, "rdap.org": _http_error(404)})
        report = enrich_one("http://some.example/a")
        by_name = {r.provider: r for r in report.results}
        for name in ("VirusTotal", "Google Safe Browsing", "URLhaus", "ThreatFox", "AlienVault OTX"):
            self.assertEqual((by_name[name].status, by_name[name].called), ("no_key", False))
        urls = " ".join(router.hosts())
        self.assertNotIn("virustotal", urls)
        self.assertNotIn("abuse.ch", urls)
        text = format_intel(report)
        consulted = next(line for line in text.splitlines() if line.startswith("Checked by:"))
        for name in ("VirusTotal", "Google Safe Browsing", "URLhaus", "ThreatFox", "AlienVault OTX"):
            self.assertNotIn(name, consulted)
            self.assertIn(name, next(l for l in text.splitlines() if l.startswith("- Not configured")))
        self.assertIn("urlscan.io", consulted)
        self.assertIn("Local IOC set", consulted)

    def test_configured_providers(self):
        names = configured_providers()
        self.assertIn("OSV.dev", names)
        self.assertIn("urlscan.io", names)
        self.assertNotIn("VirusTotal", names)
        os.environ["VIRUSTOTAL_API_KEY"] = "k"
        self.assertIn("VirusTotal", configured_providers())


class EngineTest(_Base):
    def test_budget_turns_slow_provider_into_timeout(self):
        gate = threading.Event()
        self.addCleanup(gate.set)

        def slow(_request):
            gate.wait(5)
            return {"results": []}

        self.route({"urlscan.io": slow, "rdap.org": _http_error(404)})
        os.environ.update({name: "" for name in _ALL_KEYS})
        started = datetime.now()
        report = enrich_one("slow.example", budget_s=0.3)
        self.assertLess((datetime.now() - started).total_seconds(), 2.0)
        scan = _only(report, "urlscan.io")
        self.assertEqual((scan.status, scan.detail), ("error", "timeout"))
        self.assertEqual(_only(report, "RDAP").status, "not_seen")

    def test_vt_rate_limiter(self):
        clock = [1000.0]
        bucket = src._TokenBucket(4, 60.0, clock=lambda: clock[0])
        self.assertEqual([bucket.take() for _ in range(5)], [True, True, True, True, False])
        clock[0] += 15.0
        self.assertTrue(bucket.take())
        self.assertFalse(bucket.take())

    def test_vt_rate_limit_marks_skipped(self):
        os.environ.update({name: "" for name in _ALL_KEYS})
        os.environ["VIRUSTOTAL_API_KEY"] = "vt"
        router = self.route({"virustotal.com": _vt_stats(0), "urlscan.io": {"results": []}, "rdap.org": _http_error(404)})
        results = [_only(enrich_one(f"{i}.{i}.{i}.{i}"), "VirusTotal") for i in range(1, 6)]
        self.assertEqual([r.status for r in results], ["clean"] * 4 + ["skipped"])
        self.assertFalse(results[-1].called)
        self.assertIn("rate limit", results[-1].detail)
        self.assertEqual(sum("virustotal" in u for u in router.hosts()), 4)
        consulted = format_intel(enrich_one("9.9.9.9")).splitlines()
        line = next(item for item in consulted if item.startswith("Checked by:"))
        self.assertNotIn("VirusTotal", line)

    def test_cache_avoids_second_call(self):
        router = self.route({"api.osv.dev": {"vulns": [{"id": "MAL-1"}]}})
        enrich_one("evil-pkg@1.0.0")
        enrich_one("evil-pkg@1.0.0")
        self.assertEqual(len(router.calls), 1)
        with mock.patch("bluedesk.skills.intel_sources.time.monotonic", return_value=10 ** 9):
            enrich_one("evil-pkg@1.0.0")
        self.assertEqual(len(router.calls), 2)

    def test_errors_are_not_cached(self):
        router = self.route({"api.osv.dev": urllib.error.URLError("down")})
        enrich_one("pkg@1.0.0")
        enrich_one("pkg@1.0.0")
        self.assertEqual(len(router.calls), 2)

    def test_adapter_bug_never_raises(self):
        with mock.patch.object(src, "PROVIDERS", (src._Provider("Boom", ("domain",), "", lambda *a: 1 / 0, False),)):
            report = enrich_one("x.example")
        self.assertEqual(_only(report, "Boom").status, "error")

    def test_offline_makes_no_calls(self):
        os.environ["BLUEDESK_OFFLINE"] = "1"
        router = self.route({})
        report = enrich_one("https://testsafebrowsing.appspot.com/s/phishing.html")
        self.assertEqual(router.calls, [])
        self.assertEqual(report.verdict, "malicious")
        self.assertEqual(configured_providers(), ["Local IOC set"])

    def test_enrich_many_dedupes_and_caps(self):
        os.environ["BLUEDESK_OFFLINE"] = "1"
        reports = enrich_many(["pastebin.com", "PASTEBIN.com", "junk !!", "a.example", "b.example"], max_iocs=2)
        self.assertEqual([r.ioc for r in reports], ["pastebin.com", "a.example"])

    def test_enrich_lines_cover_every_ioc_and_defang(self):
        os.environ["BLUEDESK_OFFLINE"] = "1"
        lines = enrich_lines(["https://testsafebrowsing.appspot.com/s/phishing.html", "example.org"])
        self.assertEqual(len(lines), 3)
        self.assertIn("checked 2 indicator(s)", lines[0])
        self.assertIn("MALICIOUS", lines[1])
        self.assertIn("hxxps://testsafebrowsing[.]appspot[.]com", lines[1])
        self.assertIn("example[.]org", lines[2])
        self.assertIn("no threat-intel hits", lines[2])
        self.assertNotRegex(lines[2], r"[1-9]\d*/\d+ engines")


class AggregationTest(unittest.TestCase):
    def _verdict(self, *results):
        report = IntelReport(ioc="x.example", kind="domain", results=list(results))
        src._aggregate(report)
        return report

    def test_thresholds(self):
        hit3 = SourceResult("VirusTotal", "hit", "3/90", 3, "", True)
        hit2 = SourceResult("AlienVault OTX", "hit", "2 pulses", 2, "", True)
        clean = SourceResult("VirusTotal", "clean", "0/90", 0, "", True)
        unseen = SourceResult("Local IOC set", "not_seen", "", 0, "", True)
        context = SourceResult("urlscan.io", "clean", "3 scans", 0, "", True)
        no_key = SourceResult("Google Safe Browsing", "no_key", "", 3, "", False)
        self.assertEqual(self._verdict(hit3, hit2).verdict, "malicious")
        self.assertGreaterEqual(self._verdict(hit3).score, 70)
        self.assertEqual(self._verdict(hit2, unseen).verdict, "suspicious")
        self.assertLess(self._verdict(hit2).score, 70)
        self.assertEqual(self._verdict(clean, unseen).verdict, "clean")
        self.assertEqual(self._verdict(unseen, context).verdict, "unknown")
        self.assertEqual(self._verdict(no_key, unseen).verdict, "unknown")

    def test_local_stager_host_is_suspicious(self):
        with mock.patch.dict(os.environ, {"BLUEDESK_OFFLINE": "1"}):
            report = enrich_one("gist.githubusercontent.com")
        self.assertEqual(report.verdict, "suspicious")

    def test_format_shape(self):
        report = IntelReport(ioc="debug@4.4.2", kind="npm", results=[
            SourceResult("OSV.dev", "hit", "MAL-2025-46974, GHSA-4x49-vf9v-38px", 3, "https://osv.dev/x", True),
            SourceResult("Local IOC set", "hit", "known-bad pin", 3, "", True),
        ])
        src._aggregate(report)
        text = format_intel(report)
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("**Threat Intel Agent: MALICIOUS ("))
        self.assertTrue(lines[0].endswith("for `debug@4.4.2` (npm)"))
        self.assertIn("- OSV.dev: hit (MAL-2025-46974", text)
        self.assertIn("Checked by: OSV.dev, Local IOC set", text)
        self.assertIn("**What to do now**", text)


if __name__ == "__main__":
    unittest.main()
