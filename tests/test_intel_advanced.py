"""Threat Intel advanced: CVE intelligence (NVD, EPSS, KEV), analyst context, DNS pivots, bulk triage. No network."""

import os
import unittest
import urllib.error
from unittest import mock

from bluedesk.intel import Intel
from bluedesk.skills import intel_sources as src
from bluedesk.skills.intel_bulk import enrich_text, extract_indicators
from bluedesk.skills.intel_sources import classify_ioc, enrich_one, format_intel
from tests.test_intel_sources import _ALL_KEYS, _NO_KEYS, _Router, _http_error, _only


def _nvd(cve, score=10.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", av="NETWORK", kev=False):
    record = {
        "id": cve, "published": "2024-04-12T08:15:06.230", "lastModified": "2024-12-20T00:00:00",
        "descriptions": [{"lang": "en", "value": "Command injection in the GlobalProtect feature."}],
        "metrics": {"cvssMetricV31": [{"type": "Secondary", "cvssData": {
            "version": "3.1", "vectorString": vector, "baseScore": score, "baseSeverity": "CRITICAL", "attackVector": av}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-77"}]}],
        "references": [{"url": "https://vendor.example/advisory", "tags": ["Vendor Advisory"]},
                       {"url": "https://blog.example/x", "tags": ["Exploit"]}],
    }
    if kev:
        record.update(cisaExploitAdd="2024-04-12", cisaActionDue="2024-04-19",
                      cisaRequiredAction="Apply mitigations per vendor instructions.")
    return {"totalResults": 1, "vulnerabilities": [{"cve": record}]}


def _epss(cve, value):
    return {"data": [{"cve": cve, "epss": f"{value:.9f}", "percentile": "0.990000000", "date": "2026-12-04"}]}


_KEV = {"vulnerabilities": [{"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS",
                             "dateAdded": "2024-04-12", "dueDate": "2024-04-19", "knownRansomwareCampaignUse": "Known",
                             "requiredAction": "Apply mitigations per vendor instructions."}]}


class _Base(unittest.TestCase):
    keys = _NO_KEYS

    def setUp(self):
        src._reset_state()
        env = mock.patch.dict(os.environ, dict(self.keys, BLUEDESK_OFFLINE="0", NVD_API_KEY=""))
        env.start()
        self.addCleanup(env.stop)

    def route(self, routes):
        router = _Router(routes)
        patcher = mock.patch("urllib.request.urlopen", side_effect=router)
        patcher.start()
        self.addCleanup(patcher.stop)
        return router


class ClassifyCveTest(unittest.TestCase):
    def test_cve_ids(self):
        self.assertEqual(classify_ioc("cve-2021-44228"), ("cve", "CVE-2021-44228"))
        self.assertEqual(classify_ioc("CVE-2026-139934"), ("cve", "CVE-2026-139934"))
        self.assertEqual(classify_ioc("CVE-21-1")[0], "unknown")


class CveTest(_Base):
    def test_kev_cve_is_critical_priority_with_patch_guidance(self):
        self.route({"services.nvd.nist.gov": _nvd("CVE-2024-3400"), "api.first.org": _epss("CVE-2024-3400", 0.94),
                    "known_exploited": _KEV})
        report = enrich_one("CVE-2024-3400")
        self.assertEqual((report.kind, report.verdict, report.score), ("cve", "critical-priority", 100))
        self.assertEqual(_only(report, "CISA KEV").status, "hit")
        self.assertEqual(report.confidence, "high")
        self.assertIn("T1190", [t[0] for t in report.techniques])
        self.assertFalse(any(r.provider == "Local IOC set" for r in report.results))
        text = format_intel(report)
        self.assertIn("CRITICAL-PRIORITY (100/100)", text.splitlines()[0])
        self.assertIn("exploited in the wild (CISA KEV since 2024-04-12)", text)
        self.assertIn("<https://vendor.example/advisory>", text)
        self.assertIn("CISA required action: Apply mitigations", text)
        self.assertIn("Palo Alto Networks PAN-OS", text)
        self.assertIn("[checked known exploited catalog]", text)
        self.assertIn("Checked by: ", text)
        self.assertLess(len(text), 3500)

    def test_high_cvss_low_epss_not_in_kev_is_high_priority(self):
        self.route({"services.nvd.nist.gov": _nvd("CVE-2099-0001", score=9.8), "api.first.org": _epss("CVE-2099-0001", 0.01),
                    "known_exploited": _KEV})
        report = enrich_one("CVE-2099-0001")
        self.assertEqual(report.verdict, "high-priority")
        self.assertEqual(_only(report, "CISA KEV").status, "clean")
        self.assertTrue(70 <= report.score <= 89)

    def test_epss_alone_can_make_it_critical(self):
        self.route({"services.nvd.nist.gov": _nvd("CVE-2099-0002", score=6.5), "api.first.org": _epss("CVE-2099-0002", 0.6),
                    "known_exploited": _KEV})
        self.assertEqual(enrich_one("CVE-2099-0002").verdict, "critical-priority")

    def test_kev_failure_falls_back_to_nvd_fields_and_is_not_refetched(self):
        router = self.route({"services.nvd.nist.gov": _nvd("CVE-2024-3400", kev=True),
                             "api.first.org": _epss("CVE-2024-3400", 0.02), "known_exploited": _http_error(503)})
        report = enrich_one("CVE-2024-3400")
        self.assertEqual(_only(report, "CISA KEV").status, "error")
        self.assertEqual(report.verdict, "critical-priority")
        self.assertIn("in CISA KEV (via NVD)", report.summary)
        src._CACHE.clear()  # provider cache only; the KEV negative cache must hold
        enrich_one("CVE-2024-3400")
        self.assertEqual(sum("known_exploited" in u for u in router.hosts()), 1)

    def test_kev_catalog_cached_across_cves(self):
        router = self.route({"services.nvd.nist.gov": _nvd("CVE-2024-3400"), "api.first.org": _epss("CVE-2024-3400", 0.5),
                             "known_exploited": _KEV})
        enrich_one("CVE-2024-3400")
        enrich_one("CVE-2023-0001")
        self.assertEqual(sum("known_exploited" in u for u in router.hosts()), 1)

    def test_unknown_cve(self):
        self.route({"services.nvd.nist.gov": {"totalResults": 0, "vulnerabilities": []}, "api.first.org": {"data": []},
                    "known_exploited": _KEV})
        report = enrich_one("CVE-2023-99999")
        self.assertEqual((report.verdict, report.score), ("unknown", 0))
        self.assertIn("No CVE source knows", format_intel(report))

    def test_offline_cve_makes_no_calls(self):
        os.environ["BLUEDESK_OFFLINE"] = "1"
        router = self.route({})
        report = enrich_one("CVE-2024-3400")
        self.assertEqual(router.calls, [])
        self.assertEqual(report.verdict, "unknown")
        text = format_intel(report)
        self.assertIn("could not reach", text)
        self.assertNotIn("mistyped", text)

    def test_no_cvss_yet_is_unscored_not_low_risk(self):
        record = _nvd("CVE-2026-0001")
        record["vulnerabilities"][0]["cve"]["metrics"] = {}
        self.route({"services.nvd.nist.gov": record, "api.first.org": _epss("CVE-2026-0001", 0.0004),
                    "known_exploited": _KEV})
        report = enrich_one("CVE-2026-0001")
        self.assertEqual(report.verdict, "unscored")
        self.assertNotIn("low risk", format_intel(report))

    def test_keyless_nvd_rate_limit_is_named(self):
        self.route({"services.nvd.nist.gov": _http_error(403), "api.first.org": _epss("CVE-2024-3400", 0.9),
                    "known_exploited": _KEV})
        report = enrich_one("CVE-2024-3400")
        nvd = _only(report, "NVD")
        self.assertEqual(nvd.status, "error")
        self.assertIn("rate limited", nvd.detail)
        self.assertNotIn("key rejected", format_intel(report))
        self.assertEqual(report.verdict, "critical-priority")


class ContextTest(_Base):
    keys = dict(_NO_KEYS, ABUSEIPDB_API_KEY="ab")

    def test_tor_exit_gets_t1090_003_and_reverse_dns_pivot(self):
        abuse = {"data": {"abuseConfidenceScore": 100, "totalReports": 494, "isTor": True, "isp": "Artikel10 e.V.",
                          "hostnames": ["berlin01.tor-exit.artikel10.org"], "lastReportedAt": "2026-12-05T11:07:45+00:00"}}
        ptr = {"Answer": [{"type": 12, "data": "berlin01.tor-exit.artikel10.org."}]}
        router = self.route({"abuseipdb": abuse, "dns.google": ptr, "urlscan.io": {"results": []}})
        report = enrich_one("185.220.101.1")
        self.assertEqual(report.verdict, "suspicious")  # verdict logic unchanged: one severity-2 source
        self.assertIn("T1090.003", [t[0] for t in report.techniques])
        self.assertEqual(report.confidence, "low")
        self.assertEqual(report.last_seen, "2026-12-05 (AbuseIPDB)")
        self.assertTrue(any("reverse DNS berlin01[.]tor-exit" in p for p in report.pivots))
        ptr_call = next(r for r in router.calls if "dns.google" in r.full_url)
        self.assertIn("1.101.220.185.in-addr.arpa", ptr_call.full_url)
        text = format_intel(report)
        self.assertIn("**Analyst context**", text)
        self.assertIn("- Pivots: ", text)
        checked = next(line for line in text.splitlines() if line.startswith("Checked by:"))
        self.assertNotIn("DNS", checked)

    def test_domain_pivot_resolves_ips_and_failure_is_silent(self):
        self.route({"dns.google": {"Answer": [{"type": 1, "data": "203.0.113.9"}]}, "urlscan.io": {"results": []},
                    "rdap.org": _http_error(404)})
        report = enrich_one("evil.example")
        self.assertIn("resolves to 203[.]0[.]113[.]9 via dns.google", report.pivots)
        src._reset_state()
        self.route({"dns.google": urllib.error.URLError("down"), "urlscan.io": {"results": []}, "rdap.org": _http_error(404)})
        report = enrich_one("evil2.example")
        self.assertFalse(any(r.provider == "DNS pivots" for r in report.results))

    def test_url_pivot_names_its_host_and_package_makes_no_pivot_call(self):
        os.environ["BLUEDESK_OFFLINE"] = "1"
        report = enrich_one("https://www.jsonkeeper.com/b/QJZCG")
        self.assertEqual(report.verdict, "suspicious")  # offline: local stager list only (live VT makes it malicious)
        self.assertIn("host www[.]jsonkeeper[.]com", report.pivots)
        self.assertIn("T1105", [t[0] for t in report.techniques])
        os.environ["BLUEDESK_OFFLINE"] = "0"
        router = self.route({"api.osv.dev": {"vulns": [{"id": "MAL-2025-46974"}]}})
        report = enrich_one("debug@4.4.2")
        self.assertEqual(len(router.calls), 1)
        self.assertIn("T1195.001", [t[0] for t in report.techniques])


class HashContextTest(_Base):
    keys = dict(_NO_KEYS, ABUSECH_AUTH_KEY="ach")

    def test_malware_hash_gets_t1204_002_and_first_seen(self):
        sha = "a" * 64
        self.route({"mb-api": {"query_status": "ok", "data": [{"sha256_hash": sha, "signature": "AgentTesla",
                                                                "file_type": "exe", "first_seen": "2025-01-02 10:00:00"}]},
                    "threatfox-api": {"query_status": "no_result"}})
        report = enrich_one(sha)
        self.assertIn("T1204.002", [t[0] for t in report.techniques])
        self.assertEqual(report.first_seen, "2025-01-02 (MalwareBazaar)")
        tf = _only(report, "ThreatFox")
        self.assertIn("threatfox.abuse.ch/browse.php", tf.link)


_ALERT = """[WAF] BLOCK src=185.220.101.1:44321 dst=10.0.4.12:443 host=app.example.com uri=/login
EDR: node spawned by package.json postinstall from debug@4.4.2, fetched hxxps://www[.]jsonkeeper[.]com/b/QJZCG
Mail: user clicked paypa1[.]com from alice@corp.com; see auth.log and index.js; done.Then retried
Scanner: CVE-2024-3400 on fw01 (192.168.1.1); hash 44d88612fea8a8f36de82e1278abb02f
Proxy: GET http://testsafebrowsing.appspot.com/s/phishing.html"""


class BulkTest(_Base):
    def test_extract_filters_noise_and_orders_by_kind(self):
        found, ignored = extract_indicators(_ALERT, limit=10)
        self.assertEqual(found[:2], ["https://www.jsonkeeper.com/b/QJZCG", "http://testsafebrowsing.appspot.com/s/phishing.html"])
        self.assertEqual(set(found), {"https://www.jsonkeeper.com/b/QJZCG", "44d88612fea8a8f36de82e1278abb02f",
                                      "http://testsafebrowsing.appspot.com/s/phishing.html",
                                      "185.220.101.1", "paypa1.com", "CVE-2024-3400", "debug@4.4.2"})
        for noise in ("10.0.4.12", "192.168.1.1", "app.example.com", "package.json", "auth.log", "index.js",
                      "corp.com", "alice@corp.com", "done.Then", "www.jsonkeeper.com"):
            self.assertNotIn(noise, found)
        self.assertTrue(any("10[.]0[.]4[.]12" in item for item in ignored))

    def test_limit_caps_and_reports_overflow(self):
        text = " ".join(f"8.8.{i}.{i}" for i in range(1, 12))
        found, ignored = extract_indicators(text, limit=3)
        self.assertEqual(found, ["8.8.1.1", "8.8.2.2", "8.8.3.3"])
        self.assertIn("8 more indicator(s) over the limit of 3", ignored)

    def test_enrich_text_offline_table_sorted_by_risk(self):
        os.environ["BLUEDESK_OFFLINE"] = "1"
        router = self.route({})
        text = enrich_text(_ALERT)
        self.assertEqual(router.calls, [])
        self.assertTrue(text.startswith("**Threat Intel Agent: bulk triage of 7 indicators**"))
        self.assertIn("| Indicator | Kind | Verdict | Score | Top source |", text)
        rows = [line for line in text.splitlines() if line.startswith("| `")]
        self.assertEqual(len(rows), 7)
        self.assertIn("MALICIOUS", rows[0])
        self.assertIn("MALICIOUS", rows[1])
        self.assertIn("testsafebrowsing", rows[0] + rows[1])
        self.assertIn("UNKNOWN", rows[-1])
        self.assertIn("**What to do now**", text)
        self.assertIn("Block at DNS, proxy and firewall", text)
        self.assertIn("Ignored as noise", text)
        self.assertNotIn("http://", text)
        self.assertLess(len(text), 3500)

    def test_vt_budget_goes_to_urls_and_is_reported(self):
        os.environ["VIRUSTOTAL_API_KEY"] = "vt"
        stats = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 90}}}}
        self.route({"virustotal.com": stats, "urlscan.io": {"results": []}, "rdap.org": _http_error(404)})
        text = enrich_text("ips 8.8.1.1 8.8.2.2 8.8.3.3 8.8.4.4 and http://a-site.com/x", limit=8)
        self.assertIn("VirusTotal skipped for 1 indicator(s)", text)
        url_row = next(line for line in text.splitlines() if "a-site" in line)
        self.assertNotIn("rate limit", url_row)

    def test_nothing_found_and_never_raises(self):
        self.assertIn("no indicators found", enrich_text("please check 10.0.0.1 and example.com"))
        with mock.patch("bluedesk.skills.intel_bulk.enrich_many", side_effect=RuntimeError("boom")):
            self.assertIn("bulk triage failed", enrich_text("8.8.8.8 1.1.1.1"))

    def test_intel_lookup_routes_sentences(self):
        os.environ["BLUEDESK_OFFLINE"] = "1"
        intel = Intel()
        single = intel.lookup("Our proxy logged http://testsafebrowsing.appspot.com/s/phishing.html, block it?")
        self.assertIn("Threat Intel Agent: MALICIOUS", single.splitlines()[0])
        bulk = intel.lookup(_ALERT)
        self.assertIn("bulk triage", bulk.splitlines()[0])
        self.assertIn("CVE id", intel.lookup(" "))


if __name__ == "__main__":
    unittest.main()
