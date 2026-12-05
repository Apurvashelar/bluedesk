"""Lead Agent's in-process path uses the locked names and does not invent a vendor verdict."""

import base64
import json
import os
import unittest
from unittest import mock

os.environ["BLUEDESK_OFFLINE"] = "1"
os.environ.pop("GITHUB_TOKEN", None)
os.environ.pop("GITHUB_REPO", None)
os.environ.pop("EXPRESS_REPO", None)

from bluedesk.lead import NAME, GREETING, Session, handle_text, load_express_package  # noqa: E402
from bluedesk.review import Review  # noqa: E402
from bluedesk.phish import Phish  # noqa: E402
from bluedesk.patch import Patch  # noqa: E402
from bluedesk.payment import build_request  # noqa: E402
from bluedesk.offsec import OffSec  # noqa: E402
from bluedesk.vuln import Vuln  # noqa: E402
from bluedesk.github_pr import GitHubConfigError, config, express_repo  # noqa: E402


class _JsonBody:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode()

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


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
        with mock.patch("bluedesk.lead.urllib.request.urlopen", side_effect=OSError("offline")):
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

    def test_offsec_scans_the_live_kyuto_host_after_consent(self):
        session = Session()
        text, done = handle_text(session, "scan https://kyuto-prod.onrender.com")
        self.assertIn("kyuto-prod.onrender.com", text)
        self.assertIn("I am authorized to test this target", text)
        self.assertFalse(done)
        with mock.patch("bluedesk.logic._connect", return_value="tcp mocked"):
            text, done = handle_text(session, "I am authorized to test this target")
        self.assertIn("completed", text)
        self.assertIn("Connectivity check only", text)
        self.assertIn("kyuto-prod.onrender.com", text)
        self.assertIn("not an exploit scan", text)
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

    def test_express_fetch_uses_the_response_and_falls_back(self):
        remote = {"name": "express", "dependencies": {"debug": "4.4.2", "express": "5.3.0"}}
        with mock.patch("bluedesk.lead.urllib.request.urlopen", return_value=_JsonBody(remote)):
            loaded = load_express_package()
        self.assertEqual(loaded["dependencies"]["debug"], "4.4.2")
        self.assertEqual(loaded["name"], "express")
        with mock.patch("bluedesk.lead.urllib.request.urlopen", side_effect=TimeoutError("slow")):
            loaded = load_express_package()
        self.assertEqual(loaded["name"], "express-demo-fork")
        self.assertEqual(loaded["dependencies"]["debug"], "4.4.2")

    def test_express_repo_defaults_to_the_public_fork(self):
        os.environ.pop("EXPRESS_REPO", None)
        self.assertEqual(express_repo(), "Apurvashelar/express")
        os.environ["EXPRESS_REPO"] = "https://github.com/Apurvashelar/express.git"
        try:
            self.assertEqual(express_repo(), "Apurvashelar/express")
        finally:
            os.environ.pop("EXPRESS_REPO", None)

    def test_express_yes_opens_the_debug_pin_against_master(self):
        os.environ["GITHUB_TOKEN"] = "test-token"
        os.environ.pop("EXPRESS_REPO", None)
        package = {"name": "express", "dependencies": {"debug": "4.4.2", "express": "5.3.0"}}
        calls: list[tuple[str, str, dict | None]] = []

        def urlopen(request, timeout=20):
            body = json.loads(request.data.decode()) if request.data else None
            calls.append((request.method, request.full_url, body))
            path = request.full_url.split("api.github.com", 1)[-1]
            if request.method == "GET" and path.endswith("/git/ref/heads/master"):
                return _JsonBody({"object": {"sha": "abc123"}})
            if request.method == "GET" and "/contents/package.json" in path:
                encoded = base64.b64encode(json.dumps(package).encode()).decode()
                return _JsonBody({"content": encoded, "sha": "filesha"})
            if request.method == "POST" and path.endswith("/git/refs"):
                return _JsonBody({"ref": body["ref"]})
            if request.method == "PUT" and path.endswith("/contents/package.json"):
                return _JsonBody({"content": {"sha": "newsha"}})
            if request.method == "POST" and path.endswith("/pulls"):
                return _JsonBody({"html_url": "https://github.com/Apurvashelar/express/pull/7", "number": 7})
            raise AssertionError(f"unexpected {request.method} {path}")

        session = Session()
        session.package = package
        session.stage = "await_yes"
        session.pin_target = "express"
        try:
            with mock.patch("bluedesk.github_pr.urllib.request.urlopen", side_effect=urlopen):
                text, done = handle_text(session, "yes")
        finally:
            os.environ.pop("GITHUB_TOKEN", None)
        self.assertTrue(done)
        self.assertIn("Review Agent: No known-malicious versions remain.", text)
        self.assertIn("https://github.com/Apurvashelar/express/pull/7", text)
        self.assertTrue(all("/repos/Apurvashelar/express/" in url for _method, url, _body in calls))
        ref = next(body for method, url, body in calls if method == "POST" and url.endswith("/git/refs"))
        self.assertEqual(ref["ref"], "refs/heads/bluedesk/pin-debug")
        put = next(body for method, url, body in calls if method == "PUT")
        pinned = json.loads(base64.b64decode(put["content"]))
        self.assertEqual(pinned["dependencies"]["debug"], "4.4.1")
        self.assertEqual(pinned["dependencies"]["express"], "5.3.0")
        self.assertEqual(put["branch"], "bluedesk/pin-debug")
        pull = next(body for method, url, body in calls if method == "POST" and url.endswith("/pulls"))
        self.assertEqual(pull["base"], "master")
        self.assertEqual(pull["head"], "bluedesk/pin-debug")
        self.assertEqual(pull["title"], "Pin debug 4.4.2 to 4.4.1")

    def test_fixture_yes_still_targets_kyuto_prod(self):
        os.environ["GITHUB_TOKEN"] = "test-token"
        os.environ.pop("GITHUB_REPO", None)
        package = {"name": "demo-shop", "dependencies": {"chalk": "5.6.1", "debug": "4.4.2"}}
        calls: list[tuple[str, str, dict | None]] = []

        def urlopen(request, timeout=20):
            body = json.loads(request.data.decode()) if request.data else None
            calls.append((request.method, request.full_url, body))
            path = request.full_url.split("api.github.com", 1)[-1]
            if request.method == "GET" and path == "/repos/Apurvashelar/kyuto-prod":
                return _JsonBody({"default_branch": "main"})
            if request.method == "GET" and path.endswith("/git/ref/heads/main"):
                return _JsonBody({"object": {"sha": "base"}})
            if request.method == "GET" and "/contents/package.json" in path:
                encoded = base64.b64encode(json.dumps(package).encode()).decode()
                return _JsonBody({"content": encoded, "sha": "filesha"})
            if request.method == "POST" and path.endswith("/git/refs"):
                return _JsonBody({"ref": body["ref"]})
            if request.method == "PUT":
                return _JsonBody({"content": {"sha": "next"}})
            if request.method == "POST" and path.endswith("/pulls"):
                return _JsonBody({"html_url": "https://github.com/Apurvashelar/kyuto-prod/pull/3", "number": 3})
            raise AssertionError(f"unexpected {request.method} {path}")

        session = Session()
        with mock.patch("bluedesk.github_pr.urllib.request.urlopen", side_effect=urlopen):
            try:
                text, _done = handle_text(session, "check fixture")
                text, done = handle_text(session, "yes")
            finally:
                os.environ.pop("GITHUB_TOKEN", None)
        self.assertIn("debug@4.4.2", text)
        self.assertTrue(done)
        self.assertIn("https://github.com/Apurvashelar/kyuto-prod/pull/3", text)
        self.assertTrue(all("/repos/Apurvashelar/kyuto-prod" in url for _method, url, _body in calls))
        pull = next(body for method, url, body in calls if method == "POST" and url.endswith("/pulls"))
        self.assertEqual(pull["base"], "main")
        self.assertEqual(pull["head"], "bluedesk/pin")
        self.assertEqual(pull["title"], "Pin chalk 5.6.1 to 5.6.0; Pin debug 4.4.2 to 4.4.1")

    def test_deep_scan_price_is_not_a_verdict(self):
        request = build_request("fetch1example", "session")
        self.assertEqual(request.accepted_funds[0].currency, "FET")
        self.assertEqual(request.accepted_funds[0].amount, "0.1")
        self.assertEqual(request.metadata["fet_network"], "stable-testnet")
        self.assertNotIn("malicious", (request.description or "").lower())


if __name__ == "__main__":
    unittest.main()


class HostedConfigTest(unittest.TestCase):
    def test_no_key_means_no_registration(self):
        import os
        from unittest import mock
        from bluedesk import lead

        with mock.patch.dict(os.environ, {"AGENT_ENDPOINT": "https://x.example/submit"}, clear=False):
            os.environ.pop("AGENTVERSE_API_KEY", None)
            self.assertFalse(lead.register_with_agentverse())

    def test_endpoint_from_render_url(self):
        import os
        from unittest import mock
        from bluedesk import lead

        with mock.patch.dict(os.environ, {"RENDER_EXTERNAL_URL": "https://svc.onrender.com/"}, clear=False):
            os.environ.pop("AGENT_ENDPOINT", None)
            self.assertEqual(lead.agent_endpoint(), "https://svc.onrender.com/submit")
