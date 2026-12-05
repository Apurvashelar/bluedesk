"""Lead Agent's in-process path uses the locked names and does not invent a vendor verdict."""

import base64
import json
import os
import unittest
import urllib.error
from io import BytesIO
from unittest import mock

os.environ["BLUEDESK_OFFLINE"] = "1"
os.environ.pop("GITHUB_TOKEN", None)
os.environ.pop("GITHUB_REPO", None)
os.environ.pop("EXPRESS_REPO", None)

from bluedesk.lead import NAME, GREETING, ROOT, Session, handle_text, load_express_package  # noqa: E402
from bluedesk.review import Review  # noqa: E402
from bluedesk.phish import Phish  # noqa: E402
from bluedesk.patch import Patch  # noqa: E402
from bluedesk.payment import build_request  # noqa: E402
from bluedesk.offsec import OffSec  # noqa: E402
from bluedesk.intel import Intel  # noqa: E402
from bluedesk.vuln import Vuln  # noqa: E402
from bluedesk.github_pr import GitHubConfigError, config, express_repo  # noqa: E402
from bluedesk.logic import reset_scan_limits  # noqa: E402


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
            [NAME, Vuln.name, Patch.name, Review.name, Phish.name, OffSec.name, Intel.name],
            ["Lead Agent", "Vuln Agent", "Patch Agent", "Review Agent", "Phish Agent", "OffSec Agent", "Threat Intel Agent"],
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

    def test_yes_only_acts_immediately_after_the_check(self):
        session = Session()
        handle_text(session, "check fixture")
        self.assertEqual(session.stage, "await_yes")
        self.assertEqual(session.pin_target, "fixture")
        text, _done = handle_text(session, "check email")
        self.assertIn("Phish Agent", text)
        self.assertEqual(session.stage, "idle")
        self.assertIsNone(session.package)
        self.assertEqual(session.pin_target, "")
        with mock.patch("bluedesk.lead._patch.open_pr") as open_pr:
            text, _done = handle_text(session, "yes")
        open_pr.assert_not_called()
        self.assertNotIn("GITHUB_TOKEN", text)

        session = Session()
        with mock.patch("bluedesk.lead.urllib.request.urlopen", side_effect=OSError("offline")):
            handle_text(session, "check express")
        self.assertEqual(session.pin_target, "express")
        handle_text(session, "scan repo")
        self.assertEqual(session.stage, "idle")
        self.assertIsNone(session.package)
        with mock.patch("bluedesk.lead._patch.open_pr") as open_pr:
            text, _done = handle_text(session, "yes")
        open_pr.assert_not_called()
        self.assertNotIn("Patch Agent:", text)

    def test_scan_accepts_consent_in_one_message_and_clears_pending(self):
        reset_scan_limits()
        session = Session()
        try:
            with mock.patch("bluedesk.logic._connect", return_value="tcp mocked"):
                text, done = handle_text(
                    session,
                    "scan kyuto.apurvashelar.me I am authorized to test this target",
                )
            self.assertTrue(done)
            self.assertIn("completed", text)
            self.assertIn("Allowlisted connectivity check of kyuto.apurvashelar.me on ports", text)
            self.assertNotIn("authorized to test", text.split("Allowlisted connectivity check of ", 1)[-1])
            self.assertEqual(session.pending_scan, "")

            session = Session()
            _card, done = handle_text(session, "SCAN kyuto.apurvashelar.me")
            self.assertFalse(done)
            self.assertEqual(session.pending_scan, "kyuto.apurvashelar.me")
            handle_text(session, "ping")
            self.assertEqual(session.pending_scan, "")
            text, _done = handle_text(session, "I am authorized to test this target")
            self.assertNotIn("completed", text)
            self.assertNotIn("Connectivity check only", text)
        finally:
            reset_scan_limits()

    def test_existing_pr_is_reported_and_github_errors_do_not_raise(self):
        os.environ["GITHUB_TOKEN"] = "test-token"
        os.environ.pop("EXPRESS_REPO", None)
        package = {"name": "express", "dependencies": {"debug": "4.4.2", "express": "5.3.0"}}
        pr_url = "https://github.com/Apurvashelar/express/pull/9"

        def urlopen(request, timeout=20):
            path = request.full_url.split("api.github.com", 1)[-1]
            if request.method == "GET" and path.endswith("/git/ref/heads/master"):
                return _JsonBody({"object": {"sha": "abc123"}})
            if request.method == "GET" and "/contents/package.json" in path:
                encoded = base64.b64encode(json.dumps(package).encode()).decode()
                return _JsonBody({"content": encoded, "sha": "filesha"})
            if request.method == "POST" and path.endswith("/git/refs"):
                return _JsonBody({"ref": "refs/heads/bluedesk/pin-debug"})
            if request.method == "PUT":
                raise urllib.error.HTTPError(
                    request.full_url, 409, "Conflict", {}, BytesIO(b'{"message":"sha"}')
                )
            if request.method == "GET" and "/pulls?" in path:
                return _JsonBody([{"html_url": pr_url, "number": 9}])
            raise AssertionError(f"unexpected {request.method} {path}")

        session = Session()
        session.package = package
        session.stage = "await_yes"
        session.pin_target = "express"
        try:
            with mock.patch("bluedesk.github_pr.urllib.request.urlopen", side_effect=urlopen):
                text, done = handle_text(session, "yes")
            self.assertTrue(done)
            self.assertIn(f"PR already open: {pr_url}", text)
            self.assertEqual(session.stage, "idle")

            def urlopen_down(request, timeout=20):
                raise urllib.error.HTTPError(
                    request.full_url, 500, "Oops", {}, BytesIO(b'{"message":"down"}')
                )

            session = Session()
            session.package = package
            session.stage = "await_yes"
            session.pin_target = "express"
            with mock.patch("bluedesk.github_pr.urllib.request.urlopen", side_effect=urlopen_down):
                text, done = handle_text(session, "yes")
            self.assertTrue(done)
            self.assertIn("Patch Agent:", text)
            self.assertIn("500", text)
            self.assertNotIn("PR already open", text)
        finally:
            os.environ.pop("GITHUB_TOKEN", None)

    def test_readme_demo_yes_follows_check_express_not_the_fixture(self):
        readme = (ROOT / "README.md").read_text()
        talk = readme.split("## Talk to Lead Agent", 1)[1]
        demo = talk.split("In ASI:One:", 1)[1].split("## ", 1)[0]
        email = demo.index("`check email`")
        repo = demo.index("`scan repo`")
        express = demo.index("`check express`")
        yes = demo.index("`yes`")
        scan = demo.lower().index("i am authorized to test this target")
        self.assertLess(email, repo)
        self.assertLess(repo, express)
        self.assertLess(express, yes)
        self.assertLess(yes, scan)
        numbered = [line for line in demo.splitlines() if line.lstrip()[:1].isdigit()]
        self.assertTrue(numbered[0].startswith("1. `check email`"))
        self.assertTrue(numbered[2].startswith("3. `check express`"))
        self.assertTrue(numbered[3].startswith("4. `yes`"))
        self.assertNotIn("`check fixture`", numbered[0])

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
