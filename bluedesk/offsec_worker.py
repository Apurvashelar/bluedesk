"""OffSec worker. Runs next to ARTEX and only opens outbound Agentverse connections."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from uagents import Agent, Context, Model, Protocol

from bluedesk.logic import (
    ArtexError,
    allowlisted_host,
    artex_findings_report,
    artex_start,
    artex_terminal,
)

NAME = "bluedesk-offsec"
ROOT = Path(__file__).resolve().parents[1]
_POLL_SECONDS = 60
_background: set[asyncio.Task] = set()


class DeepScanRequest(Model):
    target: str
    requester: str
    session: str
    consent: bool


class DeepScanResult(Model):
    session: str
    requester: str
    text: str
    artex_task_id: str = ""


offsec_proto = Protocol(name="bluedesk-offsec", version="1.0.0")


def lead_addresses() -> set[str]:
    raw = os.environ.get("LEAD_AGENT_ADDRESS", "")
    return {part.strip() for part in raw.replace(";", ",").split(",") if part.strip()}


def _result(msg: DeepScanRequest, text: str, task_id: str = "") -> DeepScanResult:
    return DeepScanResult(session=msg.session, requester=msg.requester, text=text, artex_task_id=task_id)


def _schedule(coro) -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        coro.close()
        return
    task = loop.create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)


async def _poll_findings(ctx: Context, sender: str, msg: DeepScanRequest, task_id: str) -> None:
    try:
        limit = int(os.environ.get("ARTEX_MAX_WAIT", "1500") or "1500")
    except ValueError:
        limit = 1500
    if limit < 0:
        limit = 0
    deadline = time.monotonic() + limit
    text = f"OffSec Agent: ARTEX task {task_id} status unknown."
    while True:
        try:
            status, text = artex_findings_report(task_id)
        except ArtexError as exc:
            status = ""
            text = f"OffSec Agent: {exc}"
        if artex_terminal(status) or time.monotonic() >= deadline:
            break
        await asyncio.sleep(min(_POLL_SECONDS, max(0.0, deadline - time.monotonic())))
    try:
        await ctx.send(sender, _result(msg, text, task_id))
    except Exception:
        ctx.logger.error("OffSec worker could not send the ARTEX result for task %s", task_id)


@offsec_proto.on_message(DeepScanRequest, replies=DeepScanResult)
async def on_deep_scan_request(ctx: Context, sender: str, msg: DeepScanRequest):
    if sender not in lead_addresses():
        await ctx.send(sender, _result(msg, "OffSec Agent: refused. Sender is not the Lead Agent."))
        return
    host = allowlisted_host(msg.target)
    if not msg.consent or not host:
        await ctx.send(
            sender,
            _result(msg, "OffSec Agent: refused. The target is not allowlisted or consent is missing."),
        )
        return
    try:
        task_id = artex_start(host)
    except ArtexError as exc:
        await ctx.send(sender, _result(msg, f"OffSec Agent: {exc}"))
        return
    await ctx.send(sender, _result(msg, f"deep scan started, ARTEX task {task_id}", task_id))
    _schedule(_poll_findings(ctx, sender, msg, task_id))


@offsec_proto.on_message(DeepScanResult)
async def on_deep_scan_result(ctx: Context, sender: str, msg: DeepScanResult):
    expected = os.environ.get("OFFSEC_WORKER_ADDRESS", "").strip()
    if not expected or sender != expected:
        ctx.logger.warning("Ignoring DeepScanResult from %s", sender)
        return
    from bluedesk.lead import create_text_chat

    await ctx.send(msg.requester, create_text_chat(msg.text))


def build_agent() -> Agent:
    seed = os.environ.get("OFFSEC_SEED", "").strip()
    if not seed:
        raise SystemExit("Set OFFSEC_SEED.")
    port = int(os.environ.get("OFFSEC_PORT", "8092"))
    return Agent(
        name=NAME,
        seed=seed,
        port=port,
        mailbox=True,
        publish_agent_details=True,
        network="testnet",
        handle="bluedesk-offsec",
        avatar_url="https://raw.githubusercontent.com/Apurvashelar/bluedesk/main/assets/avatars/offsec.jpg",
        readme_path=str(ROOT / "agentverse" / "offsec.md"),
        description="OffSec worker for allowlisted, consented ARTEX assessments.",
    )


def main() -> None:
    agent = build_agent()
    print(agent.address, flush=True)
    agent.include(offsec_proto, publish_manifest=True)
    agent.run()


if __name__ == "__main__":
    main()
