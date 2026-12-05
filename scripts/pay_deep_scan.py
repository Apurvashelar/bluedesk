"""Buyer client for the OffSec deep scan. No LLM. Funds atestfet on Dorado stable-testnet."""

from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timezone
from decimal import Decimal, ROUND_DOWN
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    TextContent,
    chat_protocol_spec,
)
from uagents_core.contrib.protocols.payment import (
    CancelPayment,
    CommitPayment,
    CompletePayment,
    RequestPayment,
    payment_protocol_spec,
)

CHAT = "deep scan kyuto.apurvashelar.me I am authorized to test this target"
_state = {"dispatched": False}
_background: list[asyncio.Task] = []


def _chat(text: str) -> ChatMessage:
    return ChatMessage(
        timestamp=datetime.now(timezone.utc),
        msg_id=uuid4(),
        content=[TextContent(type="text", text=text)],
    )


def _build() -> Agent:
    seed = os.environ.get("BUYER_SEED", "").strip()
    if not seed:
        raise SystemExit("Set BUYER_SEED.")
    return Agent(
        name="bluedesk-buyer",
        seed=seed,
        port=int(os.environ.get("BUYER_PORT", "8093")),
        mailbox=True,
        publish_agent_details=True,
        network="testnet",
    )


def _transfer(wallet, recipient: str, amount_fet: str) -> str:
    from cosmpy.aerial.client import LedgerClient, NetworkConfig
    from cosmpy.crypto.address import Address

    atoms = int((Decimal(amount_fet) * Decimal(10**18)).to_integral_value(ROUND_DOWN))
    ledger = LedgerClient(NetworkConfig.fetchai_stable_testnet())
    submitted = ledger.send_tokens(Address(recipient), atoms, "atestfet", wallet)
    submitted.wait_to_complete()
    return submitted.tx_hash


def _is_findings_summary(text: str) -> bool:
    lowered = text.lower()
    return "artex task" in lowered and " status " in lowered


def _wait_seconds() -> int:
    raw = os.environ.get("BUYER_WAIT_SECONDS", "1500") or "1500"
    try:
        seconds = int(raw)
    except ValueError:
        seconds = 1500
    return seconds if seconds >= 0 else 1500


def main() -> None:
    agent = _build()
    if "--print-wallet" in sys.argv:
        print(agent.wallet.address())
        return
    listen = "--listen" in sys.argv
    lead = os.environ.get("LEAD_ADDRESS", "").strip()
    if not listen and not lead:
        raise SystemExit("Set LEAD_ADDRESS.")

    chat_proto = Protocol(spec=chat_protocol_spec)
    payment_proto = Protocol(spec=payment_protocol_spec, role="buyer")

    @agent.on_event("startup")
    async def startup(ctx: Context):
        print(agent.wallet.address(), flush=True)

        async def _stop_after_wait() -> None:
            await asyncio.sleep(_wait_seconds())
            print("buyer wait elapsed", flush=True)
            os._exit(0)

        task = asyncio.create_task(_stop_after_wait())
        _background.append(task)
        if listen:
            print("buyer listening", flush=True)
            return
        await asyncio.sleep(20)
        await ctx.send(lead, _chat(CHAT))

    @chat_proto.on_message(ChatMessage)
    async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
        text = " ".join(item.text for item in msg.content if getattr(item, "type", None) == "text")
        print(f"ChatMessage: {text}", flush=True)
        await ctx.send(
            sender,
            ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
        )
        lowered = text.lower()
        if "dispatched" in lowered:
            _state["dispatched"] = True
        if _is_findings_summary(text):
            os._exit(0)
        if not listen and not _state["dispatched"] and ("worker offline" in lowered or "refused" in lowered):
            os._exit(1)

    @chat_proto.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        print(f"ChatAcknowledgement: {msg.acknowledged_msg_id}", flush=True)

    @payment_proto.on_message(RequestPayment)
    async def on_request(ctx: Context, sender: str, msg: RequestPayment):
        fund = msg.accepted_funds[0]
        print(
            f"RequestPayment: {msg.description} amount={fund.amount} {fund.currency} recipient={msg.recipient}",
            flush=True,
        )
        try:
            tx_hash = _transfer(agent.wallet, msg.recipient, fund.amount)
        except Exception as exc:
            print(f"transfer failed ({exc.__class__.__name__})", flush=True)
            os._exit(1)
        print(f"CommitPayment: {tx_hash}", flush=True)
        await ctx.send(
            sender,
            CommitPayment(
                funds=fund,
                recipient=msg.recipient,
                transaction_id=tx_hash,
                metadata={"buyer_fet_wallet": str(agent.wallet.address())},
            ),
        )

    @payment_proto.on_message(CompletePayment)
    async def on_complete(ctx: Context, sender: str, msg: CompletePayment):
        print(f"CompletePayment: {msg.transaction_id}", flush=True)

    @payment_proto.on_message(CancelPayment)
    async def on_cancel(ctx: Context, sender: str, msg: CancelPayment):
        print(f"CancelPayment: {msg.reason}", flush=True)
        os._exit(1)

    agent.include(chat_proto, publish_manifest=True)
    agent.include(payment_proto, publish_manifest=True)
    agent.run()


if __name__ == "__main__":
    main()
