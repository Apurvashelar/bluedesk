"""Seller flow for Phish Agent's paid deep scan. Dorado testnet, denom atestfet."""

from __future__ import annotations

import os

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

from bluedesk.phish import Phish, format_verdict

payment_proto = Protocol(spec=payment_protocol_spec, role="seller")
_wallet = None
AMOUNT = os.getenv("FIXED_FET_AMOUNT", "0.1")


def set_agent_wallet(wallet) -> None:
    global _wallet
    _wallet = wallet


def build_request(recipient: str, reference: str) -> RequestPayment:
    return RequestPayment(
        accepted_funds=[Funds(currency="FET", amount=str(AMOUNT), payment_method="fet_direct")],
        recipient=recipient,
        deadline_seconds=300,
        reference=reference,
        description="Phish Agent deep scan. Dorado stable-testnet, denom atestfet.",
        metadata={
            "fet_network": "stable-testnet",
            "mainnet": "false",
            "service": "phish_deep_scan",
            "provider_agent_wallet": recipient,
            "content": (
                "After payment, Phish Agent may call VirusTotal Public API and urlscan.io. "
                "A missing key is not a clean verdict."
            ),
        },
    )


async def request_payment(ctx: Context, user_address: str) -> None:
    recipient = str(_wallet.address()) if _wallet is not None else ""
    if not recipient:
        ctx.logger.error("Lead Agent wallet is missing; RequestPayment not sent")
        return
    await ctx.send(user_address, build_request(recipient, str(ctx.session)))


def verify_fet_payment(transaction_id: str, expected_amount_fet: str, sender: str, logger) -> bool:
    """Confirm an atestfet transfer into the Lead Agent wallet. False if it cannot be shown."""
    if _wallet is None:
        logger.error("No wallet set")
        return False
    try:
        from cosmpy.aerial.client import LedgerClient, NetworkConfig
    except ImportError as exc:
        logger.error("cosmpy is not available: %s", exc)
        return False
    try:
        ledger = LedgerClient(NetworkConfig.fetchai_stable_testnet())
        expected = int(float(expected_amount_fet) * 10**18)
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


@payment_proto.on_message(CommitPayment)
async def on_commit(ctx: Context, sender: str, msg: CommitPayment):
    buyer = ""
    if isinstance(msg.metadata, dict):
        buyer = str(msg.metadata.get("buyer_fet_wallet") or msg.metadata.get("buyer_fet_address") or "")
    verified = False
    if msg.funds.payment_method == "fet_direct" and msg.funds.currency == "FET" and buyer:
        verified = verify_fet_payment(msg.transaction_id, str(msg.funds.amount), buyer, ctx.logger)
    if not verified:
        await ctx.send(sender, CancelPayment(transaction_id=msg.transaction_id, reason="Payment verification failed"))
        return
    await ctx.send(sender, CompletePayment(transaction_id=msg.transaction_id))
    url = ctx.storage.get(f"deep:{sender}") or ""
    if not url:
        from bluedesk.lead import create_text_chat

        await ctx.send(sender, create_text_chat("Phish Agent: payment verified, but no URL was stored."))
        return
    from bluedesk.lead import create_text_chat

    await ctx.send(sender, create_text_chat("Phish Agent:\n" + format_verdict(Phish().check(str(url))), end_session=True))


@payment_proto.on_message(RejectPayment)
async def on_reject(ctx: Context, sender: str, msg: RejectPayment):
    from bluedesk.lead import create_text_chat

    await ctx.send(
        sender,
        create_text_chat(f"Lead Agent: payment was not accepted ({msg.reason or 'no reason'}). The free link check still works."),
    )
