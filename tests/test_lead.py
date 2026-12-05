"""Lead Agent's in-process path uses the locked names and does not invent a vendor verdict."""

import os
import unittest

os.environ["BLUEDESK_OFFLINE"] = "1"
os.environ.pop("GITHUB_TOKEN", None)
os.environ.pop("GITHUB_REPO", None)

from bluedesk.lead import NAME, GREETING, Session, handle_text  # noqa: E402
from bluedesk.review import Review  # noqa: E402
from bluedesk.phish import Phish  # noqa: E402
from bluedesk.patch import Patch  # noqa: E402
from bluedesk.payment import build_request  # noqa: E402
from bluedesk.offsec import OffSec  # noqa: E402
from bluedesk.vuln import Vuln  # noqa: E402
from bluedesk.github_pr import GitHubConfigError, config  # noqa: E402


class LeadPathTest(unittest.TestCase):
    def test_locked_names(self):
        self.assertEqual(
            [NAME, Vuln.name, Patch.name, Review.name, Phish.name, OffSec.name],
            ["Lead Agent", "Vuln Agent", "Patch Agent", "Review Agent", "Phish Agent", "OffSec Agent"],
        )
        self.assertIn("Vuln Agent", GREETING)
        self.assertIn("OffSec Agent", GREETING)

    def test_express_chat_flags_debug_and_leaves_chalk_alone(self):
        session = Session()
        text, done = handle_text(session, "check express")
        self.assertIn("debug@4.4.2", text)
        self.assertIn("4.4.1", text)
        self.assertNotIn("chalk", text.lower())
        self.assertFalse(done)
        text, done = handle_text(session, "yes")
        self.assertIn("Review Agent: No known-malicious versions remain.", text)
        self.assertIn("Patch Agent", text)
        self.assertTrue(done)

    def test_pin_chat_stops_before_github_without_a_token(self):
        session = Session()
        text, done = handle_text(session, "check fixture")
        self.assertIn("Vuln Agent", text)
        self.assertIn("5.6.0", text)
        self.assertFalse(done)
        text, done = handle_text(session, "yes")
        self.assertIn("Review Agent", text)
        self.assertIn("debug@4.4.2", text)
        self.assertIn("Patch Agent", text)
        self.assertIn("GITHUB_TOKEN", text)
        self.assertTrue(done)
        with self.assertRaises(GitHubConfigError):
            config()

    def test_phish_does_not_pretend_virustotal_ran(self):
        text, done = handle_text(Session(), "check https://testsafebrowsing.appspot.com/s/phishing.html")
        self.assertIn("Phish Agent", text)
        self.assertIn("VirusTotal Public API: not called", text)
        self.assertIn("urlscan.io: not called", text)
        self.assertTrue(done)

    def test_offsec_refuses_a_host_outside_the_allowlist(self):
        session = Session()
        text, done = handle_text(session, "scan example.com")
        self.assertIn("OffSec Agent", text)
        self.assertFalse(done)
        text, done = handle_text(session, "I am authorized to test this target")
        self.assertIn("refused", text)
        self.assertIn("No connection was opened", text)
        self.assertTrue(done)

    def test_offsec_acks_owner_owned_kyuto_prod_without_a_connection(self):
        session = Session()
        text, done = handle_text(session, "scan kyuto-prod")
        self.assertIn("Apurvashelar/kyuto-prod", text)
        self.assertIn("scanme.nmap.org", text)
        self.assertFalse(done)
        text, done = handle_text(session, "I am authorized to test this target")
        self.assertIn("owner-owned", text)
        self.assertIn("No connection was opened", text)
        self.assertTrue(done)

    def test_deep_scan_price_is_not_a_verdict(self):
        request = build_request("fetch1example", "session")
        self.assertEqual(request.accepted_funds[0].currency, "FET")
        self.assertEqual(request.accepted_funds[0].amount, "0.1")
        self.assertEqual(request.metadata["fet_network"], "stable-testnet")
        self.assertNotIn("malicious", (request.description or "").lower())


if __name__ == "__main__":
    unittest.main()
