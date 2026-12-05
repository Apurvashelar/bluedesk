"""Buyer client for any BlueDesk paid service. No LLM. Funds atestfet on Dorado stable-testnet.

Examples:
  python scripts/pay_service.py --message "deep scan kyuto.apurvashelar.me I am authorized to test this target"
  python scripts/pay_service.py --message-file path/to/email.eml --prefix "phish scan"
  python scripts/pay_service.py --print-wallet
  python scripts/pay_service.py --listen

Env: BUYER_SEED (required), LEAD_ADDRESS (required unless --listen/--print-wallet),
BUYER_PORT (default 8093), BUYER_WAIT_SECONDS (default for --wait-seconds, 1500).
"""

from __future__ import annotations

import argparse
import asyncio
import os
import re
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

DEEP_SCAN_MESSAGE = "deep scan kyuto.apurvashelar.me I am authorized to test this target"
# Deep scan ends on the ARTEX findings summary ("ARTEX task ... status ...").
DEEP_SCAN_DONE = r"(?is)(?=.*artex task)(?=.* status )"
# Phish scan ends on the Phish Agent verdict with a score.
PHISH_DONE = r"(?is)Phish Agent:.*score"
MAILBOX_WAIT_SECONDS = 20

_state = {"dispatched": False, "paid": False}
_background: list[asyncio.Task] = []


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _log(text: str) -> None:
    print(f"[{_now()}] {text}", flush=True)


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


async def _connect_mailbox(ctx: Context) -> None:
    """Connect this agent's Agentverse mailbox with AGENTVERSE_API_KEY, if set. Never prints the key."""
    key = os.environ.get("AGENTVERSE_API_KEY", "").strip()
    if not key:
        return
    import json
    import urllib.request

    port = int(os.environ.get("BUYER_PORT", "8093"))
    body = json.dumps({"user_token": key, "agent_type": "mailbox"}).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/connect", data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        await asyncio.sleep(2)
        status = await asyncio.to_thread(lambda: urllib.request.urlopen(request, timeout=30).status)
        _log(f"mailbox connect HTTP {status}")
    except Exception as exc:
        _log(f"mailbox connect failed: {type(exc).__name__}")


def _transfer(wallet, recipient: str, amount_fet: str) -> str:
    from cosmpy.aerial.client import LedgerClient, NetworkConfig
    from cosmpy.crypto.address import Address

    atoms = int((Decimal(amount_fet) * Decimal(10**18)).to_integral_value(ROUND_DOWN))
    ledger = LedgerClient(NetworkConfig.fetchai_stable_testnet())
    submitted = ledger.send_tokens(Address(recipient), atoms, "atestfet", wallet)
    submitted.wait_to_complete()
    return submitted.tx_hash


def _default_wait_seconds() -> int:
    raw = os.environ.get("BUYER_WAIT_SECONDS", "1500") or "1500"
    try:
        seconds = int(raw)
    except ValueError:
        seconds = 1500
    return seconds if seconds >= 0 else 1500


def default_done_regex(message: str) -> str:
    if message.lstrip().lower().startswith("phish"):
        return PHISH_DONE
    return DEEP_SCAN_DONE


def is_done(text: str, pattern: str) -> bool:
    return bool(re.search(pattern, text))


def build_message(message: str | None, message_file: str | None, prefix: str | None) -> str:
    if message_file:
        with open(message_file, encoding="utf-8", errors="replace") as handle:
            body = handle.read()
        return f"{prefix}\n{body}" if prefix else body
    text = message if message is not None else DEEP_SCAN_MESSAGE
    return f"{prefix} {text}" if prefix else text


def parse_args(argv: list[str] | None = None, default_message: str = DEEP_SCAN_MESSAGE) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Pay a BlueDesk service on Dorado testnet and print the replies.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--message", help="Chat text to send to Lead.")
    source.add_argument("--message-file", help="File whose contents are sent (e.g. a raw .eml).")
    parser.add_argument("--prefix", help="Command put before the message, e.g. 'phish scan'. With a file, it is its own line.")
    parser.add_argument("--wait-seconds", type=int, default=None, help="Give up after this many seconds (default BUYER_WAIT_SECONDS or 1500).")
    parser.add_argument("--done-regex", default=None, help="Exit 0 after a chat message (received after payment) matches this regex.")
    parser.add_argument("--print-wallet", action="store_true", help="Print the buyer FET wallet and exit.")
    parser.add_argument("--listen", action="store_true", help="Only listen; do not send a chat message.")
    parser.add_argument("--free", action="store_true", help="Free command: the done regex counts without a payment.")
    args = parser.parse_args(argv)
    if args.message is None and args.message_file is None:
        args.message = default_message
    return args


def main(argv: list[str] | None = None, default_message: str = DEEP_SCAN_MESSAGE) -> None:
    args = parse_args(argv, default_message)
    agent = _build()
    if args.print_wallet:
        print(agent.wallet.address())
        return
    listen = args.listen
    lead = os.environ.get("LEAD_ADDRESS", "").strip()
    if not listen and not lead:
        raise SystemExit("Set LEAD_ADDRESS.")
    message = build_message(args.message, args.message_file, args.prefix)
    done_regex = args.done_regex or default_done_regex(message)
    wait_seconds = args.wait_seconds if args.wait_seconds is not None and args.wait_seconds >= 0 else _default_wait_seconds()

    chat_proto = Protocol(spec=chat_protocol_spec)
    payment_proto = Protocol(spec=payment_protocol_spec, role="buyer")

    @agent.on_event("startup")
    async def startup(ctx: Context):
        print(agent.wallet.address(), flush=True)

        async def _stop_after_wait() -> None:
            await asyncio.sleep(wait_seconds)
            _log("buyer wait elapsed")
            os._exit(0)

        task = asyncio.create_task(_stop_after_wait())
        _background.append(task)
        if listen:
            _log("buyer listening")
            return
        await _connect_mailbox(ctx)
        await asyncio.sleep(MAILBOX_WAIT_SECONDS)
        first_line = message.splitlines()[0] if message else ""
        _log(f"sending ChatMessage ({len(message)} chars): {first_line[:120]}")
        await ctx.send(lead, _chat(message))

    @chat_proto.on_message(ChatMessage)
    async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
        text = " ".join(item.text for item in msg.content if getattr(item, "type", None) == "text")
        _log(f"ChatMessage: {text}")
        await ctx.send(
            sender,
            ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
        )
        lowered = text.lower()
        if "dispatched" in lowered:
            _state["dispatched"] = True
        if (_state["paid"] or listen or args.free) and is_done(text, done_regex):
            _log("final message received")
            os._exit(0)
        if not listen and not _state["dispatched"] and any(
            marker in lowered for marker in ("worker offline", "refused", "hit an error", "no allowlisted target")
        ):
            os._exit(1)

    @chat_proto.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        _log(f"ChatAcknowledgement: {msg.acknowledged_msg_id}")

    @payment_proto.on_message(RequestPayment)
    async def on_request(ctx: Context, sender: str, msg: RequestPayment):
        fund = msg.accepted_funds[0]
        service = (msg.metadata or {}).get("service", "?")
        _log(
            f"RequestPayment: service={service} {msg.description} "
            f"amount={fund.amount} {fund.currency} recipient={msg.recipient}"
        )
        try:
            tx_hash = await asyncio.to_thread(_transfer, agent.wallet, msg.recipient, fund.amount)
        except Exception as exc:
            _log(f"transfer failed ({exc.__class__.__name__})")
            os._exit(1)
        _log(f"CommitPayment: {tx_hash}")
        _state["paid"] = True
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
        _state["paid"] = True
        _log(f"CompletePayment: {msg.transaction_id}")

    @payment_proto.on_message(CancelPayment)
    async def on_cancel(ctx: Context, sender: str, msg: CancelPayment):
        _log(f"CancelPayment: {msg.reason}")
        os._exit(1)

    agent.include(chat_proto, publish_manifest=True)
    agent.include(payment_proto, publish_manifest=True)
    agent.run()


if __name__ == "__main__":
    main()
