"""The five BlueDesk specialists as their own registered uAgents chat agents.

Lead stays the front door and runs the full audit. Each specialist also has its own address,
Agentverse handle, avatar and README, so a user (or another agent) can hire one directly over the
Agent Chat Protocol. When hosted, all six agents share one uAgents Bureau: one process, one public
/submit endpoint, and the Bureau routes each envelope to the right agent by address.
"""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    TextContent,
    chat_protocol_spec,
)

ROOT = Path(__file__).resolve().parents[1]
AVATAR = "https://raw.githubusercontent.com/Apurvashelar/bluedesk/main/assets/avatars/{}.jpg"
_REPO_REF = re.compile(r"(?:https?://)?(?:www\.)?github\.com/[\w.-]+/[\w.-]+|\b[\w.-]+/[\w.-]+\b")
_PR_REF = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)/pull/(\d+)|\b([\w.-]+)/([\w.-]+)#(\d+)\b")


@dataclass
class Specialist:
    key: str
    name: str
    handle: str
    description: str
    prompts: list[str]
    tags: list[str]
    answer: Callable[[str], str]
    readme: str = field(default="")


def _chat(text: str) -> ChatMessage:
    return ChatMessage(
        timestamp=datetime.now(timezone.utc),
        msg_id=uuid4(),
        content=[TextContent(type="text", text=text), EndSessionContent(type="end-session")],
    )


# --- answers (sync; run in a worker thread; never raise) ------------------------------------------


def _vuln(text: str) -> str:
    from bluedesk import panel
    from bluedesk.lead import REPO_FIXTURE, _vuln as vuln

    raw = text.strip()
    lowered = raw.lower()
    if lowered in {"", "hi", "hello", "help", "start"}:
        return VULN_HELP
    if lowered in {"scan repo", "check repo", "sample"}:
        return vuln.report_source({".vscode/tasks.json": REPO_FIXTURE.read_text()})
    match = _REPO_REF.search(raw)
    if match:
        return panel.repo(match.group(0))
    return VULN_HELP


def _phish(text: str) -> str:
    from bluedesk import panel
    from bluedesk.lead import EMAIL_FIXTURE

    raw = text.strip()
    if raw.lower() in {"", "hi", "hello", "help", "start"}:
        return PHISH_HELP
    if raw.lower() in {"check email", "sample"}:
        raw = EMAIL_FIXTURE.read_text()
    for prefix in ("analyze email", "phish"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):].strip()
    return panel.phish(raw) + (
        "\nFor VirusTotal / Safe Browsing / abuse.ch enrichment of every link, ask BlueDesk Lead: "
        "'phish scan <email>' (0.005 testnet FET)."
    )


def _intel(text: str) -> str:
    from bluedesk.lead import _intel as intel

    raw = text.strip()
    for prefix in ("threat intel", "intel", "lookup", "check"):
        if raw.lower().startswith(prefix + " "):
            raw = raw[len(prefix):].strip()
    if raw.lower() in {"", "hi", "hello", "help", "start"}:
        return INTEL_HELP
    return intel.lookup(raw)


def _patch(text: str) -> str:
    from bluedesk.orchestrator import AuditState, _step_patch, _step_vuln

    match = _REPO_REF.search(text or "")
    if not match:
        return PATCH_HELP
    state = AuditState(target=match.group(0), consent=False)
    vuln_text = _step_vuln(state)
    if str(getattr(state.report, "verdict", "")).upper() == "ERROR":
        return vuln_text
    return _step_patch(state)


def _review(text: str) -> str:
    from bluedesk import panel
    from bluedesk.review import Review

    match = _PR_REF.search(text or "")
    if not match:
        return REVIEW_HELP
    owner, repo, number = (match.group(1), match.group(2), match.group(3)) if match.group(1) else (
        match.group(4), match.group(5), match.group(6))
    return panel.review(Review().review_pr(f"{owner}/{repo}", int(number), post=True), int(number))


VULN_HELP = (
    "**Vuln Agent (BlueDesk)**\nSend a GitHub repo and I read it read-only, never cloned or run. "
    "I flag malware, fake job-interview lures, leaked secrets and hijacked npm pins.\n"
    "Try: `https://github.com/TommyMinion/DeFi-Market` or `Apurvashelar/kyuto-prod`."
)
PHISH_HELP = (
    "**Phish Agent (BlueDesk)**\nPaste a raw email (headers and body), HTML, text or a link. "
    "I return a verdict with header forensics, lookalike domains, links, attachments and lure analysis.\n"
    "Try: `check email` for a sample."
)
INTEL_HELP = (
    "**Threat Intel Agent (BlueDesk)**\nSend one indicator: a URL, domain, IP, file hash or npm `pkg@version`. "
    "I check VirusTotal, Google Safe Browsing, AbuseIPDB, OTX, URLhaus, ThreatFox, MalwareBazaar, OSV and RDAP.\n"
    "Try: `debug@4.4.2` or `185.220.101.1`."
)
PATCH_HELP = (
    "**Patch Agent (BlueDesk)**\nSend a GitHub repo. I find hijacked or vulnerable npm pins and open a "
    "Dependabot-style fix PR on repos connected to BlueDesk.\nTry: `fix Apurvashelar/kyuto-prod`."
)
REVIEW_HELP = (
    "**Review Agent (BlueDesk)**\nSend a pull request. I review the real diff, post my checklist on GitHub, "
    "and a three-agent Tribunal checks my verdict.\nTry: `review https://github.com/Apurvashelar/kyuto-prod/pull/1`."
)

SPECIALISTS: list[Specialist] = [
    Specialist(
        "vuln", "BlueDesk Vuln Agent", "bluedesk-vuln",
        "Reads a GitHub repo read-only and flags malware, North Korean fake job-interview lures, leaked secrets "
        "and hijacked npm pins, with file:line evidence. Rules after GuardDog, Socket.dev, YARA and gitleaks.",
        ["help", "https://github.com/TommyMinion/DeFi-Market", "Apurvashelar/kyuto-prod"],
        ["security", "malware", "supply-chain", "npm", "github"], _vuln,
    ),
    Specialist(
        "phish", "BlueDesk Phish Agent", "bluedesk-phish",
        "Paste a raw email or link and get a phishing verdict: SPF/DKIM/DMARC, lookalike domains, link and "
        "attachment analysis, lure scoring and MITRE T1566 mapping. A three-agent Tribunal checks each verdict.",
        ["help", "check email"],
        ["security", "phishing", "email"], _phish,
    ),
    Specialist(
        "intel", "BlueDesk Threat Intel Agent", "bluedesk-intel",
        "One indicator in, one verdict out. Checks URLs, domains, IPs, hashes and npm versions against VirusTotal, "
        "Safe Browsing, AbuseIPDB, OTX, URLhaus, ThreatFox, MalwareBazaar, OSV and RDAP at once.",
        ["help", "debug@4.4.2", "185.220.101.1"],
        ["security", "threat-intel", "ioc"], _intel,
    ),
    Specialist(
        "patch", "BlueDesk Patch Agent", "bluedesk-patch",
        "Finds hijacked or vulnerable npm pins in a GitHub repo and opens a Dependabot-style fix PR with "
        "advisories and an aftercare checklist. Writes only to repos connected to BlueDesk.",
        ["help", "fix Apurvashelar/kyuto-prod"],
        ["security", "remediation", "npm", "github"], _patch,
    ),
    Specialist(
        "review", "BlueDesk Review Agent", "bluedesk-review",
        "Reviews a real pull request diff: manifest-only change, malicious versions gone, no git or tarball deps, "
        "exact pins. Posts the checklist on GitHub; a three-agent Tribunal checks the verdict.",
        ["help", "review https://github.com/Apurvashelar/kyuto-prod/pull/1"],
        ["security", "code-review", "github"], _review,
    ),
]


def seed_for(base_seed: str, key: str) -> str:
    return f"{base_seed}:bluedesk-{key}"


def build(base_seed: str) -> list[tuple[Specialist, Agent, str]]:
    """One chat agent per specialist. Returns (spec, agent, seed)."""
    built = []
    for spec in SPECIALISTS:
        seed = seed_for(base_seed, spec.key)
        agent = Agent(name=spec.name, seed=seed, network="testnet", description=spec.description)
        proto = Protocol(spec=chat_protocol_spec)
        _bind(proto, spec)
        agent.include(proto, publish_manifest=True)
        built.append((spec, agent, seed))
    return built


def _bind(proto: Protocol, spec: Specialist) -> None:
    @proto.on_message(ChatMessage)
    async def _on_chat(ctx: Context, sender: str, msg: ChatMessage):
        await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id))
        text = " ".join(item.text for item in msg.content if getattr(item, "type", None) == "text")
        try:
            reply = await asyncio.wait_for(asyncio.to_thread(spec.answer, text), timeout=60)
        except Exception as exc:  # the chat must always get an answer
            ctx.logger.error(f"{spec.name} failed: {type(exc).__name__}")
            reply = f"{spec.name}: something failed while handling that. Send 'help' for examples."
        await ctx.send(sender, _chat(reply))

    @proto.on_message(ChatAcknowledgement)
    async def _on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        return


def register_profile(spec: Specialist, seed: str, endpoint: str) -> bool:
    """Register one specialist on Agentverse with handle, avatar and README. No-op without a key."""
    api_key = os.environ.get("AGENTVERSE_API_KEY", "").strip()
    if not api_key or not endpoint:
        return False
    from uagents_core.protocol import ProtocolSpecification
    from uagents_core.utils.registration import (
        AgentverseConfig,
        AgentverseRegistrationRequest,
        RegistrationRequestCredentials,
        register_agent,
    )

    readme_path = ROOT / "agentverse" / f"{spec.key}.md"
    readme = readme_path.read_text() if readme_path.exists() else spec.description
    request = AgentverseRegistrationRequest(
        name=spec.name,
        endpoint=endpoint,
        protocols=[ProtocolSpecification.compute_digest(chat_protocol_spec.manifest())],
        active=True,
        handle=spec.handle,
        avatar_url=AVATAR.format(spec.key),
        description=spec.description[:300],
        readme=readme[:80000],
        starter_prompts=spec.prompts,
        metadata={"categories": ["security"], "tags": spec.tags, "is_public": "True"},
    )
    credentials = RegistrationRequestCredentials(agentverse_api_key=api_key, agent_seed_phrase=seed)
    return register_agent(request, AgentverseConfig(), credentials)
