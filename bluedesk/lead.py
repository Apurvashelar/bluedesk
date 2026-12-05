"""Lead Agent: mailbox agent locally, endpoint agent when hosted (AGENT_ENDPOINT). Other names are called in-process unless you split them later."""

from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    TextContent,
    chat_protocol_spec,
)

from bluedesk.review import Review
from bluedesk.phish import Phish
from bluedesk.github_pr import EXPRESS_BASE, EXPRESS_BRANCH, express_repo
from bluedesk.logic import ArtexError, artex_findings_report, deep_scan_host, plan_commits
from bluedesk.patch import Patch
from bluedesk.offsec import OffSec
from bluedesk.intel import Intel
from bluedesk.vuln import Vuln

NAME = "Lead Agent"
ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "package.json"
EXPRESS_FIXTURE = ROOT / "fixtures" / "express-compromised" / "package.json"
EXPRESS_PACKAGE_URL = "https://raw.githubusercontent.com/Apurvashelar/express/master/package.json"
REPO_FIXTURE = ROOT / "tests" / "fixtures" / "react-fe-exam" / ".vscode" / "tasks.json"
EMAIL_FIXTURE = ROOT / "tests" / "fixtures" / "verify-account.eml"
GREETING = (
    "Lead Agent here. Vuln Agent checks the npm pins, Review Agent re-checks them, Patch Agent opens the pull request, "
    "Phish Agent reads a link or the report inbox, Threat Intel Agent looks up an indicator, "
    "and OffSec Agent scans only an allowlisted host after consent. "
    "Say 'scan repo' for the static tasks.json check, 'check email' for the phishing fixture, or 'intel debug@4.4.2'."
)

chat_proto = Protocol(spec=chat_protocol_spec)
_vuln = Vuln()
_review = Review()
_patch = Patch()
_phish = Phish()
_intel = Intel()
_offsec = OffSec()


@dataclass
class Session:
    package: dict | None = None
    stage: str = "idle"
    pending_scan: str = ""
    pin_target: str = ""
    pending_deep: str = ""
    deep_action: str = ""
    deep_task_id: str = ""
    deep_task_status: str = ""


_sessions: dict[str, Session] = {}
_SCAN_CONSENT = "i am authorized to test this target"


def _other_command(lowered: str) -> bool:
    if lowered in {"hi", "hello", "start", "help", "ping", "scan repo", "check repo", "yes"}:
        return True
    if "email" in lowered and "check" in lowered:
        return True
    if lowered in {"check express", "check express fixture"}:
        return True
    if "check" in lowered and ("fixture" in lowered or "package" in lowered):
        return True
    if lowered.startswith("deep scan") or lowered.startswith("threat intel") or lowered.startswith("intel"):
        return True
    if "http://" in lowered or "https://" in lowered:
        return True
    return False


def _clear_pin(session: Session) -> None:
    session.stage = "idle"
    session.pin_target = ""
    session.package = None


def _scan_host(raw: str) -> str:
    rest = raw.split(maxsplit=1)[1].strip() if " " in raw else ""
    index = rest.lower().find(_SCAN_CONSENT)
    if index != -1:
        rest = rest[:index]
    return rest.strip(" \t,;:-")


def _deep_host(raw: str) -> str:
    parts = raw.split(maxsplit=2)
    rest = parts[2].strip() if len(parts) >= 3 else ""
    index = rest.lower().find(_SCAN_CONSENT)
    if index != -1:
        rest = rest[:index]
    return rest.strip(" \t,;:-")


def inprocess() -> bool:
    return os.environ.get("DEMO_INPROCESS", "1") != "0"


def load_express_package() -> dict:
    """Read the public fork's package.json. Any error uses the local fixture. Never installs it."""
    try:
        request = urllib.request.Request(
            EXPRESS_PACKAGE_URL,
            headers={"User-Agent": "bluedesk", "Accept": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode())
        if not isinstance(payload, dict):
            raise ValueError("package.json is not an object")
        return payload
    except Exception:
        return json.loads(EXPRESS_FIXTURE.read_text())


def create_text_chat(text: str, end_session: bool = False) -> ChatMessage:
    content: list = [TextContent(type="text", text=text)]
    if end_session:
        content.append(EndSessionContent(type="end-session"))
    return ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=content)


def handle_text(session: Session, text: str) -> tuple[str, bool]:
    raw = (text or "").strip()
    lowered = raw.lower()
    prefix = ""
    if not inprocess():
        prefix = (
            "Lead Agent: DEMO_INPROCESS=0, but Vuln Agent, Review Agent, Patch Agent, Phish Agent, and OffSec Agent "
            "are still functions in this process.\n"
        )
    is_findings = lowered.startswith("scan findings")
    is_status = lowered == "scan status"
    is_offsec = lowered.startswith("scan") and lowered not in {"scan repo"} and not is_findings and not is_status
    is_deep = lowered.startswith("deep scan")
    is_consent = (
        bool(session.pending_scan)
        and _SCAN_CONSENT in lowered
        and not is_offsec
        and not is_deep
        and not is_findings
        and not _other_command(lowered)
    )
    is_deep_consent = (
        bool(session.pending_deep)
        and _SCAN_CONSENT in lowered
        and not is_deep
        and not is_offsec
        and not is_findings
        and not _other_command(lowered)
    )
    if not is_offsec and not is_consent:
        session.pending_scan = ""
    if not is_deep and not is_deep_consent:
        session.pending_deep = ""
        session.deep_action = ""
    if lowered != "yes":
        _clear_pin(session)
    if lowered in {"hi", "hello", "start", "help"}:
        return prefix + GREETING, False
    if lowered == "ping":
        return prefix + "Lead Agent: pong", True
    if lowered in {"scan repo", "check repo"}:
        files = {".vscode/tasks.json": REPO_FIXTURE.read_text()}
        return prefix + _vuln.report_source(files), True
    if "email" in lowered and "check" in lowered:
        return prefix + _phish.report_email(EMAIL_FIXTURE.read_text()), True
    if lowered.startswith("threat intel") or lowered.startswith("intel"):
        return prefix + _intel.lookup(_intel_ioc(raw)), True
    if lowered in {"check express", "check express fixture"}:
        session.package = load_express_package()
        session.stage = "await_yes"
        session.pin_target = "express"
        return (
            prefix
            + "Lead Agent: asking Vuln Agent about the Express fork.\n"
            + _vuln.report(session.package)
            + _intel_for_pins(session.package)
            + "\nReply yes and Patch Agent will pin debug to 4.4.1. Review Agent re-checks after the pin.",
            False,
        )
    if "check" in lowered and ("fixture" in lowered or "package" in lowered):
        session.package = json.loads(FIXTURE.read_text())
        session.stage = "await_yes"
        session.pin_target = "fixture"
        return (
            prefix
            + "Lead Agent: asking Vuln Agent.\n"
            + _vuln.report(session.package)
            + _intel_for_pins(session.package)
            + "\nReply yes and Patch Agent will open the pull request. Review Agent runs between the two commits.",
            False,
        )
    if lowered == "yes" and session.stage == "await_yes" and session.package is not None:
        commits = plan_commits(session.package)
        first_tree = commits[0][1] if commits else session.package
        review_line = _review.report(first_tree)
        if session.pin_target == "express":
            pr_line = _patch.open_pr(
                session.package,
                repo=express_repo(),
                base=EXPRESS_BASE,
                branch=EXPRESS_BRANCH,
            )
        else:
            pr_line = _patch.open_pr(session.package)
        session.stage = "idle"
        session.pin_target = ""
        session.package = None
        trace = "\n".join(message for message, _tree in commits)
        return prefix + f"Lead Agent:\n{trace}\n{review_line}\n{pr_line}", True
    if is_status:
        if not session.deep_task_id:
            return prefix + "OffSec Agent: no deep scan is stored for this chat.", True
        shown = session.deep_task_status or "unknown"
        return prefix + f"OffSec Agent: ARTEX task {session.deep_task_id} status {shown}.", True
    if is_findings:
        parts = raw.split(maxsplit=2)
        task_id = parts[2].strip() if len(parts) >= 3 else ""
        if not task_id or task_id != session.deep_task_id:
            return prefix + "OffSec Agent: refused. That ARTEX task is not one this chat paid for.", True
        try:
            _status, findings = artex_findings_report(task_id)
        except ArtexError as exc:
            findings = f"OffSec Agent: {exc}"
        return prefix + findings, True
    if is_deep or is_deep_consent:
        target = _deep_host(raw) if is_deep else session.pending_deep
        if _SCAN_CONSENT not in lowered:
            session.pending_deep = target
            session.deep_action = ""
            return (
                prefix + _offsec.card(target) + "\nOffSec Agent: refused until consent is present.",
                False,
            )
        host = deep_scan_host(target)
        if not host:
            session.pending_deep = ""
            session.deep_action = ""
            shown = target or "(none)"
            return (
                prefix + f"OffSec Agent: refused. {shown} is not on the allowlist. No connection was opened.",
                True,
            )
        if not os.environ.get("OFFSEC_WORKER_ADDRESS", "").strip():
            session.pending_deep = ""
            session.deep_action = ""
            return prefix + "OffSec Agent: deep scan worker offline", True
        session.pending_deep = host
        session.deep_action = "request_payment"
        return (
            prefix + f"OffSec Agent: allowlisted and consented. Payment requested for the deep scan of {host}.",
            False,
        )
    if is_offsec or is_consent:
        target = _scan_host(raw) if is_offsec else session.pending_scan
        if _SCAN_CONSENT not in lowered:
            session.pending_scan = target
            return prefix + _offsec.card(target), False
        session.pending_scan = ""
        return prefix + _offsec.report(target, raw), True
    if "http://" in lowered or "https://" in lowered:
        return prefix + _phish.report(raw), True
    return prefix + GREETING, False


def _intel_ioc(raw: str) -> str:
    lowered = raw.lower()
    for prefix in ("threat intel", "intel"):
        if lowered.startswith(prefix):
            return raw[len(prefix) :].strip()
    return ""


def _intel_for_pins(package: dict) -> str:
    pins = _vuln.classify(package)
    if not pins:
        return ""
    pin = pins[0]
    return "\n" + _intel.lookup(f"{pin.package}@{pin.from_version}")


def agent_seed() -> str:
    return os.environ.get("AGENT_SEED") or os.environ.get("BLUEDESK_SEED", "lead-demo-seed-change-me")


def agent_endpoint() -> str:
    """Public /submit URL when hosted (AGENT_ENDPOINT, else Render's RENDER_EXTERNAL_URL). Empty means local mailbox mode."""
    endpoint = os.environ.get("AGENT_ENDPOINT", "").strip()
    if not endpoint and os.environ.get("RENDER_EXTERNAL_URL"):
        endpoint = os.environ["RENDER_EXTERNAL_URL"].rstrip("/") + "/submit"
    return endpoint


def build_agent() -> Agent:
    endpoint = agent_endpoint()
    port = int(os.environ.get("PORT") or os.environ.get("BLUEDESK_PORT", "8091"))
    if endpoint:
        return Agent(
            name=NAME,
            seed=agent_seed(),
            port=port,
            endpoint=[endpoint],
            network="testnet",
            handle="bluedesk-lead",
            avatar_url="https://raw.githubusercontent.com/Apurvashelar/bluedesk/main/assets/avatars/lead.jpg",
            readme_path=str(ROOT / "bluedesk" / "AGENT_README.md"),
            description=GREETING,
        )
    return Agent(
        name=NAME,
        seed=agent_seed(),
        port=port,
        mailbox=True,
        publish_agent_details=True,
        network="testnet",
        handle="bluedesk-lead",
        avatar_url="https://raw.githubusercontent.com/Apurvashelar/bluedesk/main/assets/avatars/lead.jpg",
        readme_path=str(ROOT / "bluedesk" / "AGENT_README.md"),
        description=GREETING,
    )


AGENTVERSE_NAME = "BlueDesk"
AGENTVERSE_DESCRIPTION = (
    "BlueDesk security desk: catches malicious npm pins (Sept 2025 debug/chalk compromise) and opens the pin PR, "
    "flags phishing links and emails, statically checks fake job-test repos, and runs consent-gated scans."
)
STARTER_PROMPTS = ["help", "check express", "check email", "scan repo"]


def register_with_agentverse() -> bool:
    """Register the hosted endpoint as a chat agent on Agentverse. No-op without AGENTVERSE_API_KEY or an endpoint."""
    api_key = os.environ.get("AGENTVERSE_API_KEY", "").strip()
    endpoint = agent_endpoint()
    if not api_key or not endpoint:
        return False
    from uagents_core.protocol import ProtocolSpecification
    from uagents_core.utils.registration import (
        AgentverseConfig,
        AgentverseRegistrationRequest,
        RegistrationRequestCredentials,
        register_agent,
    )

    # Same chat-protocol digest as register_chat_agent, plus handle so a restart keeps the profile.
    request = AgentverseRegistrationRequest(
        name=AGENTVERSE_NAME,
        endpoint=endpoint,
        protocols=[ProtocolSpecification.compute_digest(chat_protocol_spec.manifest())],
        active=True,
        handle="bluedesk-lead",
        avatar_url="https://raw.githubusercontent.com/Apurvashelar/bluedesk/main/assets/avatars/lead.jpg",
        description=AGENTVERSE_DESCRIPTION,
        readme=(ROOT / "bluedesk" / "AGENT_README.md").read_text(),
        starter_prompts=STARTER_PROMPTS,
        metadata={"categories": ["security"], "tags": ["security", "npm", "phishing", "supply-chain"], "is_public": "True"},
    )
    credentials = RegistrationRequestCredentials(agentverse_api_key=api_key, agent_seed_phrase=agent_seed())
    return register_agent(request, AgentverseConfig(), credentials)


def note_deep_scan(sender: str, task_id: str, status: str) -> None:
    """Remember the last paid task for this chat sender only."""
    session = _sessions.setdefault(sender, Session())
    if task_id:
        session.deep_task_id = task_id
    if status:
        session.deep_task_status = status


def load_deep_scan(sender: str, session: Session, storage) -> None:
    task_id = storage.get(f"deep_task:{sender}")
    status = storage.get(f"deep_status:{sender}")
    if task_id:
        session.deep_task_id = str(task_id)
    if status:
        session.deep_task_status = str(status)


async def maybe_request_deep_scan(ctx: Context, sender: str, session: Session) -> None:
    if session.deep_action != "request_payment":
        return
    host = session.pending_deep
    session.deep_action = ""
    session.pending_deep = ""
    if not host:
        return
    from bluedesk.payment import request_payment

    ctx.storage.set(f"deep:{sender}", host)
    await request_payment(ctx, sender, host)


def register(agent: Agent) -> None:
    from bluedesk.offsec_worker import offsec_proto
    from bluedesk.payment import payment_proto

    agent.include(chat_proto, publish_manifest=True)
    agent.include(payment_proto, publish_manifest=True)
    agent.include(offsec_proto, publish_manifest=True)


@chat_proto.on_message(ChatMessage)
async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
    await ctx.send(
        sender,
        ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
    )
    text = " ".join(item.text for item in msg.content if getattr(item, "type", None) == "text")
    session = _sessions.setdefault(sender, Session())
    load_deep_scan(sender, session, ctx.storage)
    reply, end = handle_text(session, text)
    await maybe_request_deep_scan(ctx, sender, session)
    await ctx.send(sender, create_text_chat(reply, end_session=end))


@chat_proto.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    return


def main() -> None:
    from bluedesk.payment import set_agent_wallet

    agent = build_agent()
    register(agent)
    set_agent_wallet(agent.wallet)

    @agent.on_event("startup")
    async def _agentverse(ctx: Context):
        import asyncio

        try:
            if await asyncio.to_thread(register_with_agentverse):
                ctx.logger.info(f"Registered {AGENTVERSE_NAME} on Agentverse at {agent_endpoint()}")
        except Exception as exc:  # registration must never stop the agent
            ctx.logger.error(f"Agentverse registration failed: {exc}")

    agent.run()


if __name__ == "__main__":
    main()
