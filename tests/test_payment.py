"""Paid service registry: per-service price, dispatch after CompletePayment, and the guards."""

import json
import os
import unittest
from unittest import mock

import bluedesk.payment as payment
from bluedesk.offsec_worker import DeepScanRequest
from bluedesk.payment import (
    CancelPayment,
    CommitPayment,
    CompletePayment,
    Funds,
    PaidService,
    RejectPayment,
    RequestPayment,
    expected_atestfet,
    on_commit,
    on_reject,
    phish_service,
    register_service,
    request_payment,
    request_service_payment,
    set_agent_wallet,
)


class _Store:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value):
        self.data[key] = value


class _Log:
    def __init__(self):
        self.errors = []

    def error(self, *args, **_kwargs):
        self.errors.append(args)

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


def _commit(tx: str = "ABC", amount: str = "0.1") -> CommitPayment:
    return CommitPayment(
        funds=Funds(amount=amount, currency="FET", payment_method="fet_direct"),
        recipient="fetch1lead",
        transaction_id=tx,
        metadata={"buyer_fet_wallet": "fetch1buyer"},
    )


def _texts(ctx):
    return [msg.content[0].text for _dest, msg in ctx.sent if hasattr(msg, "content")]


class PaymentRegistryTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._services = dict(payment._services)
        self._worker = os.environ.pop("OFFSEC_WORKER_ADDRESS", None)
        self.calls = []

        async def phish_paid(ctx, sender, payload):
            self.calls.append(("phish", sender, payload))

        self.phish = PaidService(
            "phish_deep_scan",
            "0.005",
            "Phish deep scan of the pasted email",
            phish_paid,
            usd_hint="≈ half a US cent per email",
        )
        register_service(self.phish)
        set_agent_wallet(_Wallet())

    def tearDown(self):
        payment._services.clear()
        payment._services.update(self._services)
        set_agent_wallet(None)
        if self._worker is None:
            os.environ.pop("OFFSEC_WORKER_ADDRESS", None)
        else:
            os.environ["OFFSEC_WORKER_ADDRESS"] = self._worker

    def test_per_service_amount_is_exact(self):
        self.assertEqual(expected_atestfet("phish_deep_scan"), 5 * 10**15)
        self.assertEqual(expected_atestfet(), 10**17)
        self.assertEqual(expected_atestfet("offsec_deep_scan"), 10**17)
        self.assertEqual(expected_atestfet("nope"), 0)

    def test_phish_service_builder_has_a_usd_hint_only_at_default_price(self):
        async def noop(*_args):
            return None

        built = phish_service(noop)
        self.assertEqual(built.name, "phish_deep_scan")
        self.assertEqual(payment.phish_usd_hint("0.005"), "≈ half a US cent per email")
        self.assertEqual(payment.phish_usd_hint("0.5"), "")

    async def test_request_stores_pending_record_and_names_the_service(self):
        ctx = _Ctx()
        await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {"email": "raw"})
        record = json.loads(ctx.storage.get("pay:agent1buyer"))
        self.assertEqual(record["service"], "phish_deep_scan")
        self.assertEqual(record["payload"], {"email": "raw"})
        self.assertEqual(record["amount"], "0.005")
        self.assertEqual(record["reference"], "session-1")
        request = ctx.sent[0][1]
        self.assertIsInstance(request, RequestPayment)
        self.assertEqual(request.metadata["service"], "phish_deep_scan")
        self.assertEqual(request.metadata["fet_network"], "stable-testnet")
        self.assertEqual(request.metadata["provider_agent_wallet"], "fetch1lead")
        self.assertEqual(request.accepted_funds[0].amount, "0.005")
        self.assertIn("0.005 testnet FET", request.description)
        self.assertIn("half a US cent", request.description)
        self.assertIn("testnet", request.metadata["content"].lower())

    def test_plain_phish_service_still_shows_fet_and_usd(self):
        async def noop(*_args):
            return None

        register_service(PaidService("phish_deep_scan", "0.005", "Phish deep scan", noop))
        request = payment.build_request("fetch1lead", "s", service="phish_deep_scan", payload={})
        self.assertIn("0.005 testnet FET", request.description)
        self.assertIn("half a US cent", request.description)

    async def test_no_wallet_leaves_no_pending_record(self):
        set_agent_wallet(None)
        ctx = _Ctx()
        await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {"email": "raw"})
        self.assertIsNone(ctx.storage.get("pay:agent1buyer"))
        self.assertEqual(ctx.sent, [])

    async def test_commit_dispatches_to_the_right_service_with_its_price(self):
        ctx = _Ctx()
        await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {"email": "raw"})
        ctx.sent.clear()
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True) as verify:
            await on_commit(ctx, "agent1buyer", _commit(amount="0.005"))
        self.assertEqual(verify.call_args.kwargs["expected"], 5 * 10**15)
        self.assertIsInstance(ctx.sent[0][1], CompletePayment)
        self.assertEqual(self.calls, [("phish", "agent1buyer", {"email": "raw"})])
        self.assertEqual(ctx.storage.get("pay:agent1buyer"), "")

    async def test_replayed_tx_is_rejected(self):
        ctx = _Ctx()
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True):
            await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {"n": 1})
            await on_commit(ctx, "agent1buyer", _commit())
            await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {"n": 2})
            await on_commit(ctx, "agent1buyer", _commit())
        self.assertEqual(len(self.calls), 1)
        cancels = [msg for _dest, msg in ctx.sent if isinstance(msg, CancelPayment)]
        self.assertEqual(cancels[-1].reason, "Payment transaction was already used")

    async def test_missing_pending_record_is_cancelled(self):
        ctx = _Ctx()
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True) as verify:
            await on_commit(ctx, "agent1buyer", _commit())
        verify.assert_not_called()
        self.assertEqual(len(ctx.sent), 1)
        self.assertIsInstance(ctx.sent[0][1], CancelPayment)
        self.assertEqual(ctx.sent[0][1].reason, "no pending paid request")

    async def test_unknown_or_malformed_pending_record_is_cancelled(self):
        ctx = _Ctx()
        ctx.storage.set("pay:agent1buyer", json.dumps({"service": "gone", "payload": {}}))
        await on_commit(ctx, "agent1buyer", _commit())
        ctx.storage.set("pay:agent1buyer", "{not json")
        await on_commit(ctx, "agent1buyer", _commit(tx="DEF"))
        self.assertTrue(all(isinstance(msg, CancelPayment) for _dest, msg in ctx.sent))
        self.assertEqual(len(ctx.sent), 2)

    async def test_on_paid_error_chats_the_user_and_does_not_raise(self):
        async def broken(_ctx, _sender, _payload):
            raise RuntimeError("boom")

        register_service(PaidService("phish_deep_scan", "0.005", "Phish", broken))
        ctx = _Ctx()
        await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {})
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True):
            await on_commit(ctx, "agent1buyer", _commit())
        self.assertIsInstance(ctx.sent[1][1], CompletePayment)
        self.assertIn("hit an error", _texts(ctx)[-1])
        self.assertTrue(ctx.logger.errors)

    async def test_underpaid_phish_amount_is_cancelled(self):
        ctx = _Ctx()
        await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {})

        class _Tx:
            events = {"transfer": {"recipient": "fetch1lead", "sender": "fetch1buyer", "amount": "4999999999999999atestfet"}}

            def is_successful(self):
                return True

        class _Ledger:
            def query_tx(self, _tx_id):
                return _Tx()

        with mock.patch("cosmpy.aerial.client.LedgerClient", return_value=_Ledger()):
            await on_commit(ctx, "agent1buyer", _commit(amount="0.005"))
        self.assertEqual(self.calls, [])
        self.assertIsInstance(ctx.sent[-1][1], CancelPayment)

    async def test_legacy_deep_key_still_dispatches_the_deep_scan(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        ctx = _Ctx()
        ctx.storage.set("deep:agent1buyer", "kyuto.apurvashelar.me")
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True) as verify:
            await on_commit(ctx, "agent1buyer", _commit())
        self.assertEqual(verify.call_args.kwargs["expected"], 10**17)
        self.assertIsInstance(ctx.sent[0][1], CompletePayment)
        self.assertEqual(ctx.sent[1][0], "agent1worker")
        self.assertIsInstance(ctx.sent[1][1], DeepScanRequest)
        self.assertEqual(ctx.sent[1][1].target, "kyuto.apurvashelar.me")
        self.assertIn("payment verified, deep scan dispatched to OffSec Agent", ctx.sent[2][1].content[0].text)
        self.assertEqual(ctx.storage.get("deep:agent1buyer"), "")

    async def test_request_payment_wrapper_stores_an_offsec_record(self):
        os.environ["OFFSEC_WORKER_ADDRESS"] = "agent1worker"
        ctx = _Ctx()
        await request_payment(ctx, "agent1buyer", "kyuto.apurvashelar.me")
        record = json.loads(ctx.storage.get("pay:agent1buyer"))
        self.assertEqual(record["service"], "offsec_deep_scan")
        self.assertEqual(record["payload"], {"host": "kyuto.apurvashelar.me"})
        self.assertEqual(
            ctx.sent[0][1].description,
            "OffSec deep scan: full ARTEX autonomous pentest of kyuto.apurvashelar.me",
        )
        with mock.patch("bluedesk.payment.verify_fet_payment", return_value=True):
            await on_commit(ctx, "agent1buyer", _commit())
        self.assertTrue(any(isinstance(msg, DeepScanRequest) for _dest, msg in ctx.sent))

    async def test_reject_is_generic_and_clears_the_pending_record(self):
        ctx = _Ctx()
        await request_service_payment(ctx, "agent1buyer", "phish_deep_scan", {})
        await on_reject(ctx, "agent1buyer", RejectPayment(reason="no funds"))
        text = _texts(ctx)[-1]
        self.assertIn("no funds", text)
        self.assertNotIn("link check", text)
        self.assertEqual(ctx.storage.get("pay:agent1buyer"), "")


if __name__ == "__main__":
    unittest.main()
