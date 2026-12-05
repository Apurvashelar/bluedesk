"""ARTEX is opt-in. Deep scan stays behind consent, the allowlist, and payment."""

import json
import os
import unittest
import urllib.error
from io import BytesIO
from unittest import mock

from bluedesk.lead import Session, handle_text, maybe_request_deep_scan
from bluedesk.logic import (
    artex_findings_report,
    artex_start,
    artex_status_line,
    reset_artex_auth,
    reset_scan_limits,
    scan_target,
)
from bluedesk.offsec_worker import (
    _poll_findings,
    DeepScanRequest,
    DeepScanResult,
    build_agent,
    on_deep_scan_request,
    on_deep_scan_result,
)
from bluedesk.payment import (
    CancelPayment,
    CommitPayment,
    CompletePayment,
    Funds,
    RequestPayment,
    on_commit,
    set_agent_wallet,
)

CONSENT = "I am authorized to test this target"
_ENV_KEYS = (
    "ARTEX_URL",
    "ARTEX_TOKEN",
    "ARTEX_USER",
    "ARTEX_PASSWORD",
    "ARTEX_LLM_PROFILE_ID",
    "OFFSEC_WORKER_ADDRESS",
    "LEAD_AGENT_ADDRESS",
    "OFFSEC_SEED",
)


class _Body:
    status = 200

    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _Store:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value):
        self.data[key] = value


class _Log:
    def error(self, *_args, **_kwargs):
        return None

    def warning(self, *_args, **_kwargs):
        return None

    def info(self, *_args, **_kwargs):
        return None


class _Ctx:
    def __init__(self):
        self.sent = []
        self.session = "session-1"
        self.storage = _Store()
        self.logger = _Log()

    async def send(self, dest, msg):
        self.sent.append((dest, msg))


class _Wallet:
    def address(self):
        return "fetch1lead"


def _commit(amount: str = "0.1") -> CommitPayment:
    return CommitPayment(
        funds=Funds(amount=amount, currency="FET", payment_method="fet_direct"),
        recipient="fetch1lead",
        transaction_id="ABC",
        metadata={"buyer_fet_wallet": "fetch1buyer"},
    )


class ArtexTest(unittest.TestCase):
    def setUp(self):
        self._saved = {key: os.environ.get(key) for key in _ENV_KEYS}
        for key in _ENV_KEYS:
            os.environ.pop(key, None)
        reset_scan_limits()
        reset_artex_auth()

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        reset_scan_limits()
        reset_artex_auth()
        set_agent_wallet(None)

    def test_flag_off_keeps_the_connectivity_check(self):
        called = []

        def probe(host, port):
            called.append((host, port))
            return f"{host}:{port}"

        def urlopen(*_args, **_kwargs):
            raise AssertionError("ARTEX was called")

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            report = scan_target("scanme.nmap.org", CONSENT, probe=probe)
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.findings[0].type, "connectivity")
        self.assertEqual(called, [("scanme.nmap.org", 80), ("scanme.nmap.org", 443)])

    def test_flag_on_creates_scope_and_resumes_in_order(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"
        calls = []

        def urlopen(request, timeout=30):
            body = json.loads(request.data.decode()) if request.data else None
            calls.append((request.method, request.full_url, body, request.get_header("Authorization")))
            if request.full_url.endswith("/api/tasks"):
                self.assertGreaterEqual(len(body["goal"]), 80)
                self.assertIn("https://scanme.nmap.org", body["goal"])
                self.assertEqual(body["llm_profile_ids"], [1])
                self.assertEqual(body["timeout_seconds"], 1800)
                self.assertIs(body["target_gate"], True)
                self.assertIs(body["seed_first_intent"], True)
                return _Body({"id": "task-9"})
            if request.full_url.endswith("/api/tasks/task-9/scope"):
                return _Body({"ok": True})
            if request.full_url.endswith("/api/tasks/task-9/control"):
                return _Body({"ok": True})
            raise AssertionError(request.full_url)

        def probe(host, port):
            raise AssertionError((host, port))

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            report = scan_target("https://scanme.nmap.org/path", CONSENT, probe=probe)
        self.assertEqual(report.status, "started")
        self.assertIn("task-9", report.summary)
        self.assertIn("say: scan findings task-9", report.summary)
        self.assertEqual(
            [(method, url) for method, url, _body, _auth in calls],
            [
                ("POST", "http://artex.test/api/tasks"),
                ("POST", "http://artex.test/api/tasks/task-9/scope"),
                ("POST", "http://artex.test/api/tasks/task-9/control"),
            ],
        )
        self.assertEqual(calls[1][2], {"kind": "subdomain", "value": "scanme.nmap.org", "reason": "owner-authorized"})
        self.assertEqual(calls[2][2], {"action": "resume_planning"})
        self.assertTrue(all(auth == "Bearer secret-token" for *_rest, auth in calls))

    def test_network_error_is_a_message(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"
        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            report = scan_target("scanme.nmap.org", CONSENT, probe=lambda *_a: "nope")
        self.assertEqual(report.status, "error")
        self.assertIn("ARTEX request failed", report.summary)

    def test_refuses_without_consent_or_allowlist_before_artex(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"

        def urlopen(*_args, **_kwargs):
            raise AssertionError("ARTEX was called")

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            no_consent = scan_target("scanme.nmap.org", "please scan")
            other = scan_target("example.com", CONSENT)
        self.assertEqual(no_consent.status, "refused")
        self.assertEqual(other.status, "refused")

    def test_findings_summary_parses_counts_and_titles(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"
        titles = [{"title": f"issue-{index}", "severity": "high"} for index in range(6)]

        def urlopen(request, timeout=30):
            if "/findings/export" in request.full_url:
                raise urllib.error.URLError("no export")
            if request.full_url.endswith("/api/tasks/task-9"):
                return _Body(
                    {"status": "running", "findings": {"critical": 1, "high": 2, "medium": 0, "low": 3}}
                )
            if request.full_url.startswith("http://artex.test/api/exploration/findings?"):
                self.assertIn("task=task-9", request.full_url)
                return _Body({"findings": titles})
            raise AssertionError(request.full_url)

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            status, text = artex_findings_report("task-9")
        self.assertEqual(status, "running")
        self.assertIn("status running", text)
        self.assertIn("critical: 1, high: 2, medium: 0, low: 3", text)
        for index in range(5):
            self.assertIn(f"issue-{index}", text)
        self.assertNotIn("issue-5", text)

        def bare(request, timeout=30):
            if "/api/tasks/" in request.full_url:
                return _Body({"status": "completed", "findings": {"critical": 0, "high": 0, "medium": 1, "low": 0}})
            return _Body([{"title": "only"}, {"name": "untitled"}])

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=bare):
            status, text = artex_findings_report("task-9")
        self.assertEqual(status, "completed")
        self.assertIn("- only", text)
        # Live ARTEX findings use "name"; it is accepted after "title".
        self.assertIn("- untitled", text)

        def items(request, timeout=30):
            if "/api/tasks/" in request.full_url:
                return _Body({"status": "completed", "findings": {}})
            return _Body({"items": [{"title": "from-items", "severity": "low"}]})

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=items):
            _status, text = artex_findings_report("task-9")
        self.assertIn("from-items", text)
        self.assertIn("critical: 0, high: 0, medium: 0, low: 0", text)

    def test_login_retries_once_after_401(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "stale"
        os.environ["ARTEX_USER"] = "owner"
        os.environ["ARTEX_PASSWORD"] = "secret"
        seen = []

        def urlopen(request, timeout=30):
            body = json.loads(request.data.decode()) if request.data else None
            auth = request.get_header("Authorization")
            seen.append((request.full_url, auth))
            if request.full_url.endswith("/api/auth/login"):
                self.assertEqual(body["username"], "owner")
                self.assertEqual(body["password"], "secret")
                self.assertFalse(auth)
                return _Body({"token": "fresh"})
            if auth == "Bearer stale":
                raise urllib.error.HTTPError(request.full_url, 401, "no", {}, BytesIO(b""))
            if request.full_url.endswith("/api/tasks"):
                return _Body({"id": "7"})
            return _Body({"ok": True})

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            task_id = artex_start("scanme.nmap.org")
        self.assertEqual(task_id, "7")
        auths = [auth for url, auth in seen if url.endswith("/api/tasks")]
        self.assertEqual(auths, ["Bearer stale", "Bearer fresh"])

    def test_http_error_does_not_raise(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"

        def urlopen(request, timeout=30):
            raise urllib.error.HTTPError(request.full_url, 503, "no", {}, BytesIO(b""))

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            report = scan_target("scanme.nmap.org", CONSENT)
        self.assertEqual(report.status, "error")
        self.assertIn("HTTP 503", report.summary)


class ArtexSummaryTest(unittest.TestCase):
    def setUp(self):
        self._saved = {key: os.environ.get(key) for key in _ENV_KEYS}
        for key in _ENV_KEYS:
            os.environ.pop(key, None)
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"
        reset_artex_auth()

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        reset_artex_auth()

    def test_titles_accept_name_summary_rule_with_severity(self):
        items = [
            {"name": "Open redirect", "severity": "Medium"},
            {"summary": "Missing HSTS", "severity": "low"},
            {"rule": "cors-wildcard"},
            {"title": "Wins over name", "name": "ignored", "severity": "high"},
            {"severity": "high"},
        ]

        def urlopen(request, timeout=30):
            if request.full_url.endswith("/api/tasks/task-9"):
                return _Body({"status": "running", "findings": {"high": 1, "medium": 1, "low": 1}})
            return _Body({"findings": items})

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            status, text = artex_findings_report("task-9")
        self.assertEqual(status, "running")
        self.assertIn("- Open redirect (medium)", text)
        self.assertIn("- Missing HSTS (low)", text)
        self.assertIn("- cors-wildcard", text)
        self.assertIn("- Wins over name (high)", text)
        self.assertNotIn("ignored", text)
        self.assertNotIn("No findings yet", text)

    def test_zero_findings_while_running_is_not_called_clean(self):
        def urlopen(request, timeout=30):
            if request.full_url.endswith("/api/tasks/task-9"):
                return _Body({"status": "running", "findings": {}})
            return _Body({"findings": []})

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            _status, text = artex_findings_report("task-9")
        self.assertIn("No findings yet; task still running; ask `scan status` later.", text)

    def test_status_line_is_live_and_never_raises(self):
        def urlopen(request, timeout=30):
            self.assertTrue(request.full_url.endswith("/api/tasks/task-9"))
            return _Body({"status": "running", "findings": {"critical": 0, "high": 2, "medium": 1, "low": 0}})

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            line = artex_status_line("task-9")
        self.assertIn("status running", line)
        self.assertIn("3 findings", line)
        self.assertIn("high: 2", line)

        def empty(request, timeout=30):
            return _Body({"status": "planning"})

        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=empty):
            self.assertIn("No findings yet; task still planning", artex_status_line("task-9"))
        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            self.assertIn("unavailable", artex_status_line("task-9"))
        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=RuntimeError("odd")):
            self.assertIn("unavailable", artex_status_line("task-9"))
        self.assertIn("not valid", artex_status_line("bad id/../x"))


class DeepScanTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._saved = {key: os.environ.get(key) for key in _ENV_KEYS}
        for key in _ENV_KEYS:
            os.environ.pop(key, None)
        reset_scan_limits()
        reset_artex_auth()

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        reset_scan_limits()
        reset_artex_auth()
        set_agent_wallet(None)

    def test_deep_scan_without_consent_is_refused(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        text, done = handle_text(Session(), "deep scan scanme.nmap.org")
        self.assertIn("refused", text.lower())
        self.assertFalse(done)
        self.assertNotIn("request_payment", text)

    def test_deep_scan_refuses_a_host_outside_the_allowlist(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        session = Session()
        text, done = handle_text(session, f"deep scan example.com {CONSENT}")
        self.assertIn("refused", text.lower())
        self.assertIn("not on the allowlist", text)
        self.assertTrue(done)
        self.assertEqual(session.deep_action, "")

    def test_missing_worker_does_not_request_payment(self):
        session = Session()
        text, done = handle_text(session, f"deep scan kyuto.apurvashelar.me {CONSENT}")
        self.assertIn("deep scan worker offline", text)
        self.assertTrue(done)
        self.assertEqual(session.deep_action, "")

    async def test_happy_path_requests_payment_and_stores_the_target(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        session = Session()
        text, _done = handle_text(session, f"deep scan kyuto.apurvashelar.me {CONSENT}")
        self.assertIn("kyuto.apurvashelar.me", text)
        self.assertEqual(session.deep_action, "request_payment")
        self.assertEqual(session.pending_deep, "kyuto.apurvashelar.me")
        set_agent_wallet(_Wallet())
        ctx = _Ctx()
        await maybe_request_deep_scan(ctx, "agent1buyer", session)
        self.assertEqual(ctx.storage.get("deep:agent1buyer"), "kyuto.apurvashelar.me")
        request = next(msg for _dest, msg in ctx.sent if isinstance(msg, RequestPayment))
        self.assertEqual(request.metadata["service"], "offsec_deep_scan")
        self.assertEqual(request.metadata["fet_network"], "stable-testnet")
        self.assertEqual(request.accepted_funds[0].amount, "0.1")
        self.assertEqual(
            request.description,
            "OffSec deep scan: full ARTEX autonomous pentest of kyuto.apurvashelar.me",
        )
        self.assertEqual(ctx.sent[0][0], "agent1buyer")

    async def test_verified_commit_dispatches_to_the_worker(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        ctx = _Ctx()
        ctx.storage.set("deep:agent1buyer", "kyuto.apurvashelar.me")
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True):
            await on_commit(ctx, "agent1buyer", _commit())
        self.assertIsInstance(ctx.sent[0][1], CompletePayment)
        self.assertEqual(ctx.sent[1][0], "agent1worker")
        request = ctx.sent[1][1]
        self.assertIsInstance(request, DeepScanRequest)
        self.assertEqual(request.target, "kyuto.apurvashelar.me")
        self.assertEqual(ctx.storage.get("deep:agent1buyer"), "")
        self.assertTrue(request.consent)
        self.assertEqual(request.requester, "agent1buyer")
        self.assertIn("payment verified, deep scan dispatched to OffSec Agent", ctx.sent[2][1].content[0].text)

    async def test_failed_verification_cancels_and_does_not_reach_the_worker(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        ctx = _Ctx()
        ctx.storage.set("deep:agent1buyer", "scanme.nmap.org")
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=False):
            await on_commit(ctx, "agent1buyer", _commit())
        self.assertEqual(len(ctx.sent), 1)
        self.assertIsInstance(ctx.sent[0][1], CancelPayment)
        self.assertFalse(any(isinstance(msg, DeepScanRequest) for _dest, msg in ctx.sent))

    async def test_worker_rejects_a_sender_that_is_not_the_lead(self):
        os.environ["LEAD_AGENT_ADDRESS"] = "agent1lead"
        ctx = _Ctx()

        def urlopen(*_args, **_kwargs):
            raise AssertionError("ARTEX was called")

        message = DeepScanRequest(
            target="scanme.nmap.org",
            requester="agent1buyer",
            session="s",
            consent=True,
        )
        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            await on_deep_scan_request(ctx, "agent1stranger", message)
            self.assertIn("refused", ctx.sent[0][1].text.lower())
            self.assertIn("not the Lead", ctx.sent[0][1].text)
            await on_deep_scan_request(
                ctx,
                "agent1lead",
                DeepScanRequest(target="scanme.nmap.org", requester="agent1buyer", session="s", consent=False),
            )
        self.assertIn("consent", ctx.sent[1][1].text.lower())

    async def test_worker_rejects_a_host_outside_the_allowlist(self):
        os.environ["LEAD_AGENT_ADDRESS"] = "agent1lead"
        ctx = _Ctx()
        await on_deep_scan_request(
            ctx,
            "agent1lead",
            DeepScanRequest(target="example.com", requester="agent1buyer", session="s", consent=True),
        )
        self.assertIn("not allowlisted", ctx.sent[0][1].text)

    async def test_result_relay_reaches_the_requester(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        ctx = _Ctx()
        message = DeepScanResult(
            session="s",
            requester="agent1buyer",
            text="deep scan started, ARTEX task 4",
            artex_task_id="4",
        )
        await on_deep_scan_result(ctx, "agent1worker", message)
        self.assertEqual(ctx.sent[0][0], "agent1buyer")
        self.assertIn("deep scan started, ARTEX task 4", ctx.sent[0][1].content[0].text)
        await on_deep_scan_result(ctx, "agent1other", message)
        self.assertEqual(len(ctx.sent), 1)

    def test_worker_requires_a_seed(self):
        with self.assertRaises(SystemExit):
            build_agent()

    def test_scan_findings_command_reports_the_summary(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"

        def urlopen(request, timeout=30):
            if request.full_url.endswith("/api/tasks/task-9"):
                return _Body({"status": "running", "findings": {"critical": 0, "high": 1, "medium": 0, "low": 0}})
            return _Body({"items": [{"title": "open-port", "severity": "low"}]})

        session = Session()
        session.deep_task_id = "task-9"
        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            text, done = handle_text(session, "scan findings task-9")
            refused, _done = handle_text(Session(), "scan findings task-9")
        self.assertIn("not one this chat paid for", refused)
        self.assertTrue(done)
        self.assertIn("status running", text)
        self.assertIn("open-port", text)

    def test_two_message_consent_can_request_payment(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        session = Session()
        text, done = handle_text(session, "deep scan kyuto.apurvashelar.me")
        self.assertIn("refused", text.lower())
        self.assertFalse(done)
        text, done = handle_text(session, CONSENT)
        self.assertEqual(session.deep_action, "request_payment")
        self.assertEqual(session.pending_deep, "kyuto.apurvashelar.me")
        self.assertFalse(done)
        self.assertIn("kyuto.apurvashelar.me", text)

    def test_deep_scan_refuses_scanme(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        session = Session()
        text, done = handle_text(session, f"deep scan scanme.nmap.org {CONSENT}")
        self.assertIn("not on the allowlist", text)
        self.assertTrue(done)
        self.assertEqual(session.deep_action, "")

    def test_scan_status_is_per_sender(self):
        session = Session()
        session.deep_task_id = "task-9"
        session.deep_task_status = "started"
        text, done = handle_text(session, "scan status")
        self.assertTrue(done)
        self.assertIn("task-9", text)
        self.assertIn("started", text)
        other, _done = handle_text(Session(), "scan status")
        self.assertIn("no deep scan", other)

    async def test_same_tx_hash_dispatches_once(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        ctx = _Ctx()
        ctx.storage.set("deep:agent1buyer", "kyuto.apurvashelar.me")
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True):
            await on_commit(ctx, "agent1buyer", _commit())
            ctx.storage.set("deep:agent1buyer", "kyuto.apurvashelar.me")
            await on_commit(ctx, "agent1buyer", _commit())
        requests = [msg for _dest, msg in ctx.sent if isinstance(msg, DeepScanRequest)]
        self.assertEqual(len(requests), 1)

    async def test_one_atestfet_does_not_dispatch(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        set_agent_wallet(_Wallet())
        ctx = _Ctx()
        ctx.storage.set("deep:agent1buyer", "kyuto.apurvashelar.me")

        class _Tx:
            events = {"transfer": {"recipient": "fetch1lead", "sender": "fetch1buyer", "amount": "1atestfet"}}

            def is_successful(self):
                return True

        class _Ledger:
            def query_tx(self, _tx_id):
                return _Tx()

        with mock.patch("cosmpy.aerial.client.LedgerClient", return_value=_Ledger()):
            await on_commit(ctx, "agent1buyer", _commit())
        self.assertFalse(any(isinstance(msg, DeepScanRequest) for _dest, msg in ctx.sent))
        self.assertTrue(any(isinstance(msg, CancelPayment) for _dest, msg in ctx.sent))


    async def test_report_window_end_with_zero_findings_says_so(self):
        os.environ["ARTEX_URL"] = "http://artex.test"
        os.environ["ARTEX_TOKEN"] = "secret-token"
        os.environ["DEEP_SCAN_REPORT_MINUTES"] = "0"
        self.addCleanup(os.environ.pop, "DEEP_SCAN_REPORT_MINUTES", None)
        ctx = _Ctx()

        def urlopen(request, timeout=30):
            if request.full_url.endswith("/api/tasks/task-9"):
                return _Body({"status": "running", "findings": {"critical": 0, "high": 0, "medium": 0, "low": 0}})
            return _Body({"findings": []})

        message = DeepScanRequest(target="kyuto.apurvashelar.me", requester="agent1buyer", session="s", consent=True)
        with mock.patch("bluedesk.logic.urllib.request.urlopen", side_effect=urlopen):
            await _poll_findings(ctx, "agent1lead", message, "task-9")
        text = ctx.sent[0][1].text
        self.assertIn("status running", text)
        self.assertIn("No findings yet; task still running; ask `scan status` later.", text)


if __name__ == "__main__":
    unittest.main()
