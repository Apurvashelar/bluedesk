"""Desk's in-process path uses the locked names and does not invent a vendor verdict."""

import os
import unittest

os.environ["BLUEDESK_OFFLINE"] = "1"
os.environ.pop("GITHUB_TOKEN", None)
os.environ.pop("GITHUB_REPO", None)

from bluedesk.desk import NAME, GREETING, Session, handle_text  # noqa: E402
from bluedesk.gate import Gate  # noqa: E402
from bluedesk.intel import Intel  # noqa: E402
from bluedesk.patchman import PatchMan  # noqa: E402
from bluedesk.payment import build_request  # noqa: E402
from bluedesk.breakman import Breakman  # noqa: E402
from bluedesk.zerodon import Zerodon  # noqa: E402
from bluedesk.github_pr import GitHubConfigError, config  # noqa: E402


class DeskPathTest(unittest.TestCase):
    def test_locked_names(self):
        self.assertEqual(
            [NAME, Zerodon.name, PatchMan.name, Gate.name, Intel.name, Breakman.name],
            ["Desk", "Zerodon", "PatchMan", "Gate", "Intel", "Breakman"],
        )
        self.assertIn("Zerodon", GREETING)
        self.assertIn("Breakman", GREETING)

    def test_express_chat_flags_debug_and_leaves_chalk_alone(self):
        session = Session()
        text, done = handle_text(session, "check express")
        self.assertIn("debug@4.4.2", text)
        self.assertIn("4.4.1", text)
        self.assertNotIn("chalk", text.lower())
        self.assertFalse(done)
        text, done = handle_text(session, "yes")
        self.assertIn("Gate: No known-malicious versions remain.", text)
        self.assertIn("PatchMan", text)
        self.assertTrue(done)

    def test_pin_chat_stops_before_github_without_a_token(self):
        session = Session()
        text, done = handle_text(session, "check fixture")
        self.assertIn("Zerodon", text)
        self.assertIn("5.6.0", text)
        self.assertFalse(done)
        text, done = handle_text(session, "yes")
        self.assertIn("Gate", text)
        self.assertIn("debug@4.4.2", text)
        self.assertIn("PatchMan", text)
        self.assertIn("GITHUB_TOKEN", text)
        self.assertTrue(done)
        with self.assertRaises(GitHubConfigError):
            config()

    def test_intel_does_not_pretend_virustotal_ran(self):
        text, done = handle_text(Session(), "check https://testsafebrowsing.appspot.com/s/phishing.html")
        self.assertIn("Intel", text)
        self.assertIn("VirusTotal Public API: not called", text)
        self.assertIn("urlscan.io: not called", text)
        self.assertTrue(done)

    def test_breakman_refuses_a_host_outside_the_allowlist(self):
        session = Session()
        text, done = handle_text(session, "scan example.com")
        self.assertIn("Breakman", text)
        self.assertFalse(done)
        text, done = handle_text(session, "I am authorized to test this target")
        self.assertIn("refused", text)
        self.assertIn("No connection was opened", text)
        self.assertTrue(done)

    def test_breakman_acks_owner_owned_kyuto_prod_without_a_connection(self):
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
