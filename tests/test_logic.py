"""Round-1 chalk pin, rereview still sees debug, links name vendors honestly, scan stays gated."""

import json
import os
import unittest
from pathlib import Path

os.environ["BLUEDESK_OFFLINE"] = "1"

from bluedesk.logic import (  # noqa: E402
    check_links,
    classify_packages,
    plan_commits,
    rereview,
    reset_scan_limits,
    scan_target,
    supply_report,
)

FIXTURE = {
    "name": "demo-shop",
    "private": True,
    "dependencies": {"chalk": "5.6.1", "debug": "4.4.2"},
}


class LogicTest(unittest.TestCase):
    def test_round_shape(self):
        first = classify_packages(FIXTURE)
        self.assertEqual([(p.package, p.to_version) for p in first], [("chalk", "5.6.0")])
        self.assertEqual(first[0].advisory_ids, ("MAL-2025-46969",))

        commits = plan_commits(FIXTURE)
        self.assertEqual(len(commits), 2)
        after_round_1 = commits[0][1]
        review = rereview(after_round_1)
        self.assertFalse(review.clean)
        self.assertEqual(review.findings[0].package, "debug")
        self.assertEqual(review.findings[0].from_version, "4.4.2")
        self.assertIn("MAL-2025-46974", review.findings[0].advisory_ids)

        self.assertEqual(commits[1][1]["dependencies"]["chalk"], "5.6.0")
        self.assertEqual(commits[1][1]["dependencies"]["debug"], "4.4.1")
        self.assertTrue(rereview(commits[1][1]).clean)
        self.assertEqual(classify_packages(commits[1][1]), [])

    def test_express_debug_pin_then_gate_is_clean(self):
        package = json.loads(
            (Path(__file__).resolve().parents[1] / "fixtures" / "express-compromised" / "package.json").read_text()
        )
        pins = classify_packages(package)
        self.assertEqual([(pin.package, pin.from_version, pin.to_version) for pin in pins], [("debug", "4.4.2", "4.4.1")])
        self.assertIn("MAL-2025-46974", pins[0].advisory_ids)
        self.assertIn("GHSA-4x49-vf9v-38px", pins[0].advisory_ids)
        commits = plan_commits(package)
        self.assertEqual(len(commits), 1)
        self.assertEqual(commits[0][1]["dependencies"]["debug"], "4.4.1")
        self.assertEqual(commits[0][1]["dependencies"]["express"], "5.3.0")
        self.assertTrue(rereview(commits[0][1]).clean)

    def test_check_links_names_sources_without_pretending(self):
        verdict = check_links(
            "see https://testsafebrowsing.appspot.com/s/phishing.html and https://example.com"
        )
        self.assertEqual(verdict.label, "malicious")
        names = [source.name for source in verdict.sources]
        self.assertEqual(names, ["VirusTotal Public API", "urlscan.io"])
        self.assertTrue(all(not source.called for source in verdict.sources))
        self.assertIn("not a VirusTotal", " ".join(verdict.evidence))

    def test_scan_refuses_without_consent_or_allowlist(self):
        reset_scan_limits()
        called = []

        def probe(host, port):
            called.append((host, port))
            return "should not run"

        no_consent = scan_target("scanme.nmap.org", "please scan", probe=probe)
        other = scan_target(
            "example.com",
            "I am authorized to test this target",
            probe=probe,
        )
        self.assertEqual(no_consent.status, "refused")
        self.assertEqual(other.status, "refused")
        self.assertEqual(called, [])

        reset_scan_limits()
        ok = scan_target(
            "https://scanme.nmap.org/path",
            "I am authorized to test this target",
            probe=lambda host, port: f"{host}:{port}",
        )
        self.assertEqual(ok.status, "completed")
        self.assertEqual(ok.target, "scanme.nmap.org")
        self.assertIn("Authorized testing only", ok.disclaimer)

    def test_supply_report_names_the_pin_and_the_aftercare(self):
        text = supply_report(classify_packages(FIXTURE))
        self.assertIn("Severity: critical", text)
        self.assertIn("chalk@5.6.1", text)
        self.assertIn("Do not npm install", text)
        self.assertIn("npm cache clean --force", text)

    def test_scanme_does_not_call_baseline(self):
        reset_scan_limits()
        called = []
        report = scan_target(
            "scanme.nmap.org",
            "I am authorized to test this target",
            probe=lambda host, port: f"{host}:{port}",
            baseline=lambda host: called.append(host) or ["unused"],
        )
        self.assertEqual(called, [])
        self.assertEqual(report.findings[0].type, "connectivity")
        self.assertEqual(report.findings[0].severity, "info")

    def test_kyuto_prod_is_owner_owned_and_opens_no_socket(self):
        reset_scan_limits()
        called = []

        def probe(host, port):
            called.append((host, port))
            return "should not run"

        report = scan_target(
            "https://github.com/Apurvashelar/kyuto-prod",
            "I am authorized to test this target",
            probe=probe,
            baseline=lambda host: called.append(("baseline", host)) or ["unused"],
        )
        refused = scan_target("github.com", "I am authorized to test this target", probe=probe)
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.target, "kyuto-prod")
        self.assertEqual(report.findings[0].type, "owner-owned")
        self.assertIn("No connection was opened", " ".join(report.evidence))
        self.assertEqual(refused.status, "refused")
        self.assertEqual(called, [])

    def test_kyuto_hosts_are_on_the_allowlist_without_env(self):
        os.environ.pop("BLUEDESK_JUICE_SHOP", None)
        reset_scan_limits()
        called = []

        def probe(host, port):
            called.append((host, port))
            return f"{host}:{port}"

        refused = scan_target("kyuto-prod.onrender.com", "please scan", probe=probe)
        self.assertEqual(refused.status, "refused")
        self.assertEqual(called, [])

        live = scan_target(
            "https://kyuto-prod.onrender.com/app",
            "I am authorized to test this target",
            probe=probe,
            baseline=lambda host: called.append(("baseline", host)) or ["unused"],
        )
        self.assertEqual(live.status, "completed")
        self.assertEqual(live.target, "kyuto-prod.onrender.com")
        self.assertEqual(live.findings[0].type, "connectivity")
        self.assertEqual(called, [("kyuto-prod.onrender.com", 80), ("kyuto-prod.onrender.com", 443)])

        reset_scan_limits()
        called.clear()
        soon = scan_target(
            "kyuto.apurvashelar.me",
            "I am authorized to test this target",
            probe=probe,
            baseline=lambda host: called.append(("baseline", host)) or ["unused"],
        )
        self.assertEqual(soon.status, "completed")
        self.assertEqual(soon.target, "kyuto.apurvashelar.me")
        self.assertEqual(soon.findings[0].type, "connectivity")
        self.assertEqual(called, [("kyuto.apurvashelar.me", 80), ("kyuto.apurvashelar.me", 443)])


if __name__ == "__main__":
    unittest.main()
