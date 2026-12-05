"""Seller flow for OffSec Agent's paid deep scan. Dorado testnet, denom atestfet."""

from __future__ import annotations

import os
from decimal import Decimal, ROUND_DOWN

from uagents import Context, Protocol
from uagents_core.contrib.protocols.payment import (
    CancelPayment,
    CommitPayment,
    CompletePayment,
    Funds,
    RejectPayment,
    RequestPayment,
    payment_protocol_spec,
)

payment_proto = Protocol(spec=payment_protocol_spec, role="seller")
_wallet = None
AMOUNT = os.getenv("FIXED_FET_AMOUNT", "0.1")


def set_agent_wallet(wallet) -> None:
    global _wallet
    _wallet = wallet


def build_request(recipient: str, reference: str, host: str = "") -> RequestPayment:
    shown = host or "the allowlisted host"
    return RequestPayment(
        accepted_funds=[Funds(currency="FET", amount=str(AMOUNT), payment_method="fet_direct")],
        recipient=recipient,
        deadline_seconds=300,
        reference=reference,
        description=f"OffSec deep scan: full ARTEX autonomous pentest of {shown}",
        metadata={
            "fet_network": "stable-testnet",
            "mainnet": "false",
            "service": "offsec_deep_scan",
            "provider_agent_wallet": recipient,
            "content": "After payment, OffSec Agent starts an ARTEX assessment of the allowlisted host.",
        },
    )


async def request_payment(ctx: Context, user_address: str, host: str = "") -> None:
    recipient = str(_wallet.address()) if _wallet is not None else ""
    if not recipient:
        ctx.logger.error("Lead Agent wallet is missing; RequestPayment not sent")
        return
    await ctx.send(user_address, build_request(recipient, str(ctx.session), host))


def expected_atestfet() -> int:
    """FIXED_FET_AMOUNT in atestfet. 0.1 FET is 10**17. Never uses float."""
    raw = os.getenv("FIXED_FET_AMOUNT", "0.1") or "0.1"
    try:
        atoms = (Decimal(raw) * Decimal(10**18)).to_integral_value(ROUND_DOWN)
    except Exception:
        return 0
    if atoms < 0:
        return 0
    return int(atoms)


def verify_fet_payment(transaction_id: str, sender: str, logger) -> bool:
    """Confirm an atestfet transfer into the Lead Agent wallet. False if it cannot be shown."""
    if _wallet is None:
        logger.error("No wallet set")
        return False
    expected = expected_atestfet()
    if expected <= 0:
        logger.error("FIXED_FET_AMOUNT is not a positive FET amount")
        return False
    try:
        from cosmpy.aerial.client import LedgerClient, NetworkConfig
    except ImportError as exc:
        logger.error("cosmpy is not available: %s", exc)
        return False
    try:
        ledger = LedgerClient(NetworkConfig.fetchai_stable_testnet())
        recipient = str(_wallet.address())
        tx_response = ledger.query_tx(transaction_id)
        if not tx_response.is_successful():
            return False
        for event_type, attrs in tx_response.events.items():
            if event_type != "transfer":
                continue
            amount = str(attrs.get("amount", ""))
            if (
                attrs.get("recipient") == recipient
                and attrs.get("sender") == sender
                and amount.endswith("atestfet")
                and int(amount.removesuffix("atestfet")) >= expected
            ):
                return True
        return False
    except Exception as exc:
        logger.error("Payment verification failed: %s", exc)
        return False


def _used_tx_ids(ctx: Context) -> set[str]:
    raw = str(ctx.storage.get("used_fet_tx") or "")
    return {part for part in raw.split(",") if part}


def _remember_tx(ctx: Context, transaction_id: str) -> None:
    used = _used_tx_ids(ctx)
    used.add(transaction_id)
    ctx.storage.set("used_fet_tx", ",".join(sorted(used)))


@payment_proto.on_message(CommitPayment)
async def on_commit(ctx: Context, sender: str, msg: CommitPayment):
    from bluedesk.lead import create_text_chat, note_deep_scan
    from bluedesk.logic import deep_scan_host

    transaction_id = (msg.transaction_id or "").strip()
    if transaction_id and transaction_id in _used_tx_ids(ctx):
        await ctx.send(
            sender,
            CancelPayment(transaction_id=transaction_id, reason="Payment transaction was already used"),
        )
        return
    buyer = ""
    if isinstance(msg.metadata, dict):
        buyer = str(msg.metadata.get("buyer_fet_wallet") or msg.metadata.get("buyer_fet_address") or "")
    verified = False
    if msg.funds.payment_method == "fet_direct" and msg.funds.currency == "FET" and buyer:
        verified = verify_fet_payment(transaction_id, buyer, ctx.logger)
    if not verified:
        await ctx.send(sender, CancelPayment(transaction_id=transaction_id, reason="Payment verification failed"))
        return
    if transaction_id:
        _remember_tx(ctx, transaction_id)
    await ctx.send(sender, CompletePayment(transaction_id=transaction_id))
    host = deep_scan_host(str(ctx.storage.get(f"deep:{sender}") or ""))
    ctx.storage.set(f"deep:{sender}", "")
    if not host:
        await ctx.send(sender, create_text_chat("OffSec Agent: payment verified, but no allowlisted target was stored."))
        return
    worker = os.environ.get("OFFSEC_WORKER_ADDRESS", "").strip()
    if not worker:
        await ctx.send(sender, create_text_chat("OffSec Agent: deep scan worker offline"))
        return
    from bluedesk.offsec_worker import DeepScanRequest

    await ctx.send(
        worker,
        DeepScanRequest(target=host, requester=sender, session=str(ctx.session), consent=True),
    )
    note_deep_scan(sender, "", "dispatched")
    ctx.storage.set(f"deep_status:{sender}", "dispatched")
    await ctx.send(sender, create_text_chat("payment verified, deep scan dispatched to OffSec Agent"))


@payment_proto.on_message(RejectPayment)
async def on_reject(ctx: Context, sender: str, msg: RejectPayment):
    from bluedesk.lead import create_text_chat

    await ctx.send(
        sender,
        create_text_chat(f"Lead Agent: payment was not accepted ({msg.reason or 'no reason'}). The free link check still works."),
    )
