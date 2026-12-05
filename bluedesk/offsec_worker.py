"""OffSec worker. Runs next to ARTEX and only opens outbound Agentverse connections."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from uagents import Agent, Context, Model, Protocol

from bluedesk.logic import (
    artex_approve_targets,
    artex_resume,
    ArtexError,
    artex_findings_report,
    artex_start,
    artex_terminal,
    deep_scan_host,
)

NAME = "bluedesk-offsec"
ROOT = Path(__file__).resolve().parents[1]
_POLL_SECONDS = 20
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


def _report_window_seconds() -> int:
    raw = os.environ.get("DEEP_SCAN_REPORT_MINUTES", "20") or "20"
    try:
        minutes = int(raw)
    except ValueError:
        minutes = 20
    if minutes < 0:
        minutes = 0
    return minutes * 60


async def _poll_findings(ctx: Context, sender: str, msg: DeepScanRequest, task_id: str) -> None:
    deadline = time.monotonic() + _report_window_seconds()
    text = f"OffSec Agent: ARTEX task {task_id} status unknown."
    while True:
        decided = await asyncio.to_thread(artex_approve_targets, task_id)
        if decided:
            ctx.logger.info("ARTEX target gate for task %s: %s", task_id, ", ".join(decided))
        try:
            # Export titles (with severity) are tried first inside artex_findings_report.
            status, text = artex_findings_report(task_id)
            if decided and str(status).lower() == "paused":
                await asyncio.to_thread(artex_resume, task_id)
        except ArtexError as exc:
            status = ""
            text = f"OffSec Agent: {exc}"
        if artex_terminal(status) or time.monotonic() >= deadline:
            break
        await asyncio.sleep(min(_POLL_SECONDS, max(0.0, deadline - time.monotonic())))
    try:
        await ctx.send(sender, _result(msg, text, task_id))
        ctx.logger.info("DeepScanResult sent task %s", task_id)
    except Exception:
        ctx.logger.error("OffSec worker could not send the ARTEX result for task %s", task_id)


@offsec_proto.on_message(DeepScanRequest, replies=DeepScanResult)
async def on_deep_scan_request(ctx: Context, sender: str, msg: DeepScanRequest):
    ctx.logger.info("DeepScanRequest received from %s host %s", sender, msg.target)
    if sender not in lead_addresses():
        await ctx.send(sender, _result(msg, "OffSec Agent: refused. Sender is not the Lead Agent."))
        return
    host = deep_scan_host(msg.target)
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
    ctx.logger.info("ARTEX task created %s", task_id)
    started = f"OffSec Agent: ARTEX task {task_id} started on {host}. Findings will follow."
    await ctx.send(sender, _result(msg, started, task_id))
    ctx.logger.info("DeepScanResult sent task %s", task_id)
    _schedule(_poll_findings(ctx, sender, msg, task_id))


@offsec_proto.on_message(DeepScanResult)
async def on_deep_scan_result(ctx: Context, sender: str, msg: DeepScanResult):
    expected = os.environ.get("OFFSEC_WORKER_ADDRESS", "").strip()
    if not expected or sender != expected:
        ctx.logger.warning("Ignoring DeepScanResult from %s", sender)
        return
    from bluedesk.lead import create_text_chat, note_deep_scan

    status = "started" if "Findings will follow" in (msg.text or "") else ""
    marker = " status "
    if marker in (msg.text or ""):
        status = msg.text.split(marker, 1)[1].split(".", 1)[0].strip() or status
    if msg.artex_task_id:
        note_deep_scan(msg.requester, msg.artex_task_id, status or "updated")
        ctx.storage.set(f"deep_task:{msg.requester}", msg.artex_task_id)
    if status:
        ctx.storage.set(f"deep_status:{msg.requester}", status)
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
        handle=os.environ.get("OFFSEC_HANDLE", "bluedesk-offsec"),
        avatar_url="https://raw.githubusercontent.com/Apurvashelar/bluedesk/main/assets/avatars/offsec-worker.jpg",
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
