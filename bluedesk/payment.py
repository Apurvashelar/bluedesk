"""Seller flow for BlueDesk paid services. Dorado testnet, denom atestfet.

Each paid service is a PaidService in a small registry. Lead asks for payment with
request_service_payment(ctx, sender, "<service>", payload). The pending request is kept in
ctx.storage under pay:{sender}. When the buyer commits, on_commit verifies the on-chain
transfer against that service's price, sends CompletePayment, then runs service.on_paid.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_DOWN
from typing import Awaitable, Callable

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

OFFSEC_DEEP_SCAN = "offsec_deep_scan"
PHISH_DEEP_SCAN = "phish_deep_scan"
AMOUNT = os.getenv("FIXED_FET_AMOUNT", "0.1") or "0.1"
PHISH_FET_AMOUNT = os.getenv("PHISH_FET_AMOUNT", "0.005") or "0.005"
_DEFAULT_PHISH_AMOUNT = "0.005"
DEADLINE_SECONDS = 300


@dataclass
class PaidService:
    name: str
    amount_fet: str
    description: str
    on_paid: Callable[[Context, str, dict], Awaitable[None]]
    # Optional human price hint, e.g. "≈ half a US cent per email". Only shown when set.
    usd_hint: str = ""
    # Append "<amount> testnet FET (Dorado)" to the description when it does not name FET.
    show_price: bool = True


_services: dict[str, PaidService] = {}


def register_service(service: PaidService) -> None:
    _services[service.name] = service


def get_service(name: str) -> PaidService | None:
    return _services.get(name)


def set_agent_wallet(wallet) -> None:
    global _wallet
    _wallet = wallet


def fet_to_atestfet(amount_fet: str) -> int:
    """Decimal FET string to atestfet. 0.1 FET is 10**17. Never uses float. 0 if invalid."""
    try:
        atoms = (Decimal(str(amount_fet)) * Decimal(10**18)).to_integral_value(ROUND_DOWN)
    except (InvalidOperation, ValueError, TypeError):
        return 0
    if atoms < 0:
        return 0
    return int(atoms)


def expected_atestfet(service: str = OFFSEC_DEEP_SCAN) -> int:
    """The registered service's price in atestfet. 0 if the service is unknown or the price is bad."""
    paid = _services.get(service)
    if paid is None:
        return 0
    return fet_to_atestfet(paid.amount_fet)


def phish_usd_hint(amount_fet: str) -> str:
    """USD hint only for the default phish price, so an override never shows a wrong figure."""
    try:
        if Decimal(str(amount_fet)) == Decimal(_DEFAULT_PHISH_AMOUNT):
            return "≈ half a US cent per email"
    except (InvalidOperation, ValueError, TypeError):
        pass
    return ""


def phish_service(on_paid: Callable[[Context, str, dict], Awaitable[None]]) -> PaidService:
    """Convenience builder for the phish deep scan. Lead supplies on_paid."""
    return PaidService(
        name=PHISH_DEEP_SCAN,
        amount_fet=PHISH_FET_AMOUNT,
        description="Phish deep scan: full Phish Agent analysis of the pasted email",
        on_paid=on_paid,
        usd_hint=phish_usd_hint(PHISH_FET_AMOUNT),
    )


class _Blank(dict):
    def __missing__(self, key):
        return ""


def describe(service: PaidService, payload: dict | None = None) -> str:
    """Render the RequestPayment description. {placeholders} come from the payload."""
    values = _Blank({k: v for k, v in (payload or {}).items() if isinstance(v, (str, int, float))})
    values.setdefault("amount", service.amount_fet)
    try:
        text = service.description.format_map(values)
    except (ValueError, IndexError, AttributeError):
        text = service.description
    if service.show_price and "FET" not in text:
        price = f"{service.amount_fet} testnet FET (Dorado)"
        hint = service.usd_hint
        if not hint and service.name == PHISH_DEEP_SCAN:
            hint = phish_usd_hint(service.amount_fet)
        if hint:
            price = f"{price} {hint}"
        text = f"{text}. Price: {price}"
    return text


def build_request(
    recipient: str,
    reference: str,
    host: str = "",
    *,
    service: str = OFFSEC_DEEP_SCAN,
    payload: dict | None = None,
) -> RequestPayment:
    paid = _services[service]
    data = dict(payload or {})
    if service == OFFSEC_DEEP_SCAN:
        if host:
            data.setdefault("host", host)
        if not data.get("host"):
            data["host"] = "the allowlisted host"
    description = describe(paid, data)
    return RequestPayment(
        accepted_funds=[Funds(currency="FET", amount=str(paid.amount_fet), payment_method="fet_direct")],
        recipient=recipient,
        deadline_seconds=DEADLINE_SECONDS,
        reference=reference,
        description=description,
        metadata={
            "agent": "bluedesk-lead",
            "fet_network": "stable-testnet",
            "mainnet": "false",
            "service": paid.name,
            "provider_agent_wallet": recipient,
            "amount_atestfet": str(fet_to_atestfet(paid.amount_fet)),
            "content": f"{description}. Dorado testnet FET only. After payment, BlueDesk runs this service and replies in this chat.",
        },
    )


def _pending_key(sender: str) -> str:
    return f"pay:{sender}"


async def request_service_payment(ctx: Context, user_address: str, service: str, payload: dict) -> None:
    paid = _services.get(service)
    if paid is None:
        ctx.logger.error(f"Unknown paid service {service!r}; RequestPayment not sent")
        return
    recipient = str(_wallet.address()) if _wallet is not None else ""
    if not recipient:
        ctx.logger.error("Lead Agent wallet is missing; RequestPayment not sent")
        return
    reference = str(ctx.session)
    record = {
        "service": paid.name,
        "payload": dict(payload or {}),
        "amount": str(paid.amount_fet),
        "reference": reference,
    }
    ctx.storage.set(_pending_key(user_address), json.dumps(record))
    if paid.name != OFFSEC_DEEP_SCAN:
        # A newer non-deep-scan request replaces any older legacy deep scan request.
        ctx.storage.set(f"deep:{user_address}", "")
    await ctx.send(user_address, build_request(recipient, reference, service=paid.name, payload=record["payload"]))


async def request_payment(ctx: Context, user_address: str, host: str = "") -> None:
    """Back-compat wrapper: ask for the OffSec deep scan of host."""
    await request_service_payment(ctx, user_address, OFFSEC_DEEP_SCAN, {"host": host})


def verify_fet_payment(transaction_id: str, sender: str, logger, expected: int | None = None) -> bool:
    """Confirm an atestfet transfer into the Lead Agent wallet. False if it cannot be shown."""
    if _wallet is None:
        logger.error("No wallet set")
        return False
    if expected is None:
        expected = expected_atestfet()
    if expected <= 0:
        logger.error("Paid service price is not a positive FET amount")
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


def load_pending(ctx: Context, sender: str) -> dict | None:
    """The pending paid request for sender, or the legacy deep:{sender} host. None if neither."""
    raw = ctx.storage.get(_pending_key(sender))
    if raw:
        try:
            record = json.loads(raw) if isinstance(raw, str) else dict(raw)
        except (ValueError, TypeError):
            record = None
        if isinstance(record, dict) and record.get("service"):
            payload = record.get("payload")
            record["payload"] = payload if isinstance(payload, dict) else {}
            return record
    host = str(ctx.storage.get(f"deep:{sender}") or "")
    if host:
        return {"service": OFFSEC_DEEP_SCAN, "payload": {"host": host}, "legacy": True}
    return None


def clear_pending(ctx: Context, sender: str, service: str = "") -> None:
    ctx.storage.set(_pending_key(sender), "")
    if not service or service == OFFSEC_DEEP_SCAN:
        ctx.storage.set(f"deep:{sender}", "")


@payment_proto.on_message(CommitPayment)
async def on_commit(ctx: Context, sender: str, msg: CommitPayment):
    from bluedesk.lead import create_text_chat

    transaction_id = (msg.transaction_id or "").strip()
    if transaction_id and transaction_id in _used_tx_ids(ctx):
        await ctx.send(
            sender,
            CancelPayment(transaction_id=transaction_id, reason="Payment transaction was already used"),
        )
        return
    pending = load_pending(ctx, sender)
    if pending is None:
        await ctx.send(sender, CancelPayment(transaction_id=transaction_id, reason="no pending paid request"))
        return
    service = _services.get(str(pending.get("service")))
    if service is None:
        ctx.logger.error(f"Pending paid request names an unknown service {pending.get('service')!r}")
        await ctx.send(sender, CancelPayment(transaction_id=transaction_id, reason="no pending paid request"))
        return
    expected = fet_to_atestfet(service.amount_fet)
    buyer = ""
    if isinstance(msg.metadata, dict):
        buyer = str(msg.metadata.get("buyer_fet_wallet") or msg.metadata.get("buyer_fet_address") or "")
    verified = False
    if msg.funds.payment_method == "fet_direct" and msg.funds.currency == "FET" and buyer and expected > 0:
        verified = verify_fet_payment(transaction_id, buyer, ctx.logger, expected=expected)
    if not verified:
        await ctx.send(sender, CancelPayment(transaction_id=transaction_id, reason="Payment verification failed"))
        return
    if transaction_id:
        _remember_tx(ctx, transaction_id)
    await ctx.send(sender, CompletePayment(transaction_id=transaction_id))
    clear_pending(ctx, sender, service.name)
    try:
        await service.on_paid(ctx, sender, dict(pending.get("payload") or {}))
    except Exception as exc:
        ctx.logger.error(f"Paid service {service.name} failed after payment: {exc!r}")
        await ctx.send(
            sender,
            create_text_chat(
                f"Lead Agent: payment verified (tx {transaction_id or 'n/a'}), but {service.name} hit an error "
                "while running. Please try again or contact the BlueDesk team with this tx id."
            ),
        )


async def _offsec_deep_scan_on_paid(ctx: Context, sender: str, payload: dict) -> None:
    from bluedesk.lead import create_text_chat, note_deep_scan
    from bluedesk.logic import deep_scan_host

    host = deep_scan_host(str(payload.get("host") or ""))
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


register_service(
    PaidService(
        name=OFFSEC_DEEP_SCAN,
        amount_fet=AMOUNT,
        description="OffSec deep scan: full ARTEX autonomous pentest of {host}",
        on_paid=_offsec_deep_scan_on_paid,
        show_price=False,
    )
)


@payment_proto.on_message(RejectPayment)
async def on_reject(ctx: Context, sender: str, msg: RejectPayment):
    from bluedesk.lead import create_text_chat

    pending = load_pending(ctx, sender)
    clear_pending(ctx, sender, str((pending or {}).get("service") or ""))
    await ctx.send(
        sender,
        create_text_chat(
            f"Lead Agent: payment was not accepted ({msg.reason or 'no reason'}). "
            "Nothing was charged, and the free BlueDesk checks still work."
        ),
    )
