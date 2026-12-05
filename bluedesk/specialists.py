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
_PR_PHRASE = re.compile(r"(?:pull request|PR)\s*#?(\d+)\s+(?:on|in|of|for)\s+(?:https?://github\.com/)?([\w.-]+)/([\w.-]+)", re.I)
_PHISH_SAMPLES = (
    (("direct-deposit", "direct deposit", "payroll", "bank details", "bank account"), "advanced/payroll_change_bec.eml"),
    (("call a number", "call the number", "phone number", "callback", "renewal invoice"), "advanced/callback_invoice.eml"),
    (("voicemail",), "advanced/fake_voicemail.eml"),
    (("auto-download", "downloads a file", "smuggl"), "advanced/html_smuggling_attachment.eml"),
    (("docusign", "vendor agreement", "invoice", "html attachment"), "docusign_html_attachment.eml"),
    (("ceo", "gift card", "wire transfer", "executive"), "ceo_giftcard_bec.eml"),
    (("newsletter", "legitimate", "marketing"), "clean_newsletter.eml"),
    (("microsoft", "m365", "office 365", "password", "reported", "suspicious", "sample", "check email"), "m365_credential_harvest.eml"),
)


_MENTION = re.compile(r"^\s*(?:@[\w.-]+[\s,:]*)+")


def strip_mentions(text: str) -> str:
    """ASI:One may forward '@bluedesk-lead ...' with the mention still on the front."""
    return _MENTION.sub("", text or "", count=1)


def extract_iocs(text: str, limit: int = 3) -> list[str]:
    """Indicators named in a sentence: URLs, IPs, hashes, domains, npm/PyPI versions. Order kept, deduped."""
    from bluedesk.skills.intel_sources import classify_ioc

    found: list[str] = []
    for token in (text or "").split():
        token = token.strip(".,;:!?()<>\"'`[]{}")
        if not token or "/" in token and not token.lower().startswith(("http", "hxxp")):
            continue
        kind, normalized = classify_ioc(token)
        if kind in {"unknown", "email"} or normalized in found:
            continue
        found.append(normalized)
        if len(found) >= limit:
            break
    return found


def phish_sample(text: str) -> str:
    """A named sample email for a plain-language request, or '' when the text names none."""
    lowered = (text or "").lower()
    for words, name in _PHISH_SAMPLES:
        if any(word in lowered for word in words):
            path = ROOT / "tests" / "fixtures" / "phish" / name
            if path.exists():
                return path.read_text()
    return ""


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
    from bluedesk.skills.phish_analysis import looks_like_email

    raw = text.strip()
    for prefix in ("analyze email", "phish"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):].strip()
    if raw.lower() in {"", "hi", "hello", "help", "start"}:
        return PHISH_HELP
    if not ("\n" in raw and looks_like_email(raw)) and "http" not in raw.lower():
        sample = phish_sample(raw)
        if not sample:
            return PHISH_HELP
        raw = sample
    return panel.phish(raw) + (
        "\nFor VirusTotal, Google Safe Browsing and abuse.ch enrichment of every link, ask BlueDesk Lead: "
        "'phish scan <email>' (0.005 testnet FET)."
    )


def _intel(text: str) -> str:
    from bluedesk.skills.intel_sources import enrich_one, format_intel

    raw = (text or "").strip()
    if raw.lower() in {"", "hi", "hello", "help", "start"}:
        return INTEL_HELP
    iocs = extract_iocs(raw)
    if "\n" in raw.strip() or len(iocs) > 1:
        # A pasted alert or log: triage every indicator in one table, like a SOC analyst.
        try:
            from bluedesk.skills.intel_bulk import enrich_text

            table = enrich_text(raw)
            if table:
                return table
        except Exception:
            pass
    if not iocs:
        return INTEL_HELP
    return "\n\n".join(format_intel(enrich_one(ioc, budget_s=10.0)) for ioc in iocs[:1])


def _patch(text: str) -> str:
    from bluedesk.orchestrator import AuditState, _step_patch, _step_vuln

    match = _REPO_REF.search(text or "")
    if not match:
        return PATCH_HELP
    state = AuditState(target=match.group(0), consent=False)
    vuln_text = _step_vuln(state)
    if str(getattr(state.report, "verdict", "")).upper() == "ERROR":
        return vuln_text
    wants_pr = any(word in (text or "").lower() for word in ("open", "create", "raise", "submit"))
    if state.flagged and state.owner and not wants_pr:
        # "Plan ..." and questions get the full read-only plan; only an explicit request opens or updates a PR.
        from bluedesk.patch import Patch

        try:
            return Patch().plan(f"{state.owner}/{state.repo}", findings=state.flagged).message
        except Exception:
            pass
    return _step_patch(state)


def _review(text: str) -> str:
    from bluedesk import panel
    from bluedesk.review import Review

    phrase = _PR_PHRASE.search(text or "")
    match = _PR_REF.search(text or "")
    if phrase:
        number, owner, repo = phrase.group(1), phrase.group(2), phrase.group(3)
    elif match:
        owner, repo, number = (match.group(1), match.group(2), match.group(3)) if match.group(1) else (
            match.group(4), match.group(5), match.group(6))
    else:
        return REVIEW_HELP
    return panel.review(Review().review_pr(f"{owner}/{repo}", int(number), post=True), int(number))


VULN_HELP = (
    "**BlueDesk Vuln Agent: vulnerability and supply-chain management**\n"
    "Send a GitHub repository. I read it without cloning or running it. I report malware, fake job-interview "
    "lures, leaked secrets and compromised or vulnerable dependencies, with file and line evidence.\n"
    "Example: `Vet this take-home assessment before our engineers open it: https://github.com/TommyMinion/DeFi-Market`"
)
PHISH_HELP = (
    "**BlueDesk Phish Agent: email security**\n"
    "Paste a reported email with its headers, or a suspicious link. I check sender authentication, impersonation, "
    "links, attachments and social-engineering language, and I tell you what to do next.\n"
    "Example: `Investigate the 'password expires today' email our finance team reported`"
)
INTEL_HELP = (
    "**BlueDesk Threat Intel Agent: threat intelligence**\n"
    "Send an indicator from your logs: an IP, domain, URL, file hash, package version or CVE id, or paste a whole "
    "alert. I query 13 intelligence sources, including VirusTotal, AbuseIPDB, OTX, abuse.ch, NVD, FIRST EPSS and "
    "the CISA exploited-vulnerabilities catalog, and give a verdict with confidence, evidence and next steps.\n"
    "Example: `Our WAF logged repeated login attempts from 185.220.101.1. Should we block it?`"
)
PATCH_HELP = (
    "**BlueDesk Patch Agent: remediation**\n"
    "Send a GitHub repository. I find compromised or vulnerable dependencies and open a remediation pull request "
    "with advisories and an aftercare checklist.\n"
    "Example: `Open a remediation PR for the compromised npm dependencies in Apurvashelar/kyuto-prod`"
)
REVIEW_HELP = (
    "**BlueDesk Review Agent: secure code review**\n"
    "Send a pull request. I review the actual diff against a security checklist, post the review on GitHub, "
    "and a three-agent Tribunal checks my verdict.\n"
    "Example: `Security-review pull request #1 on Apurvashelar/kyuto-prod before we merge it`"
)

SPECIALISTS: list[Specialist] = [
    Specialist(
        "vuln", "BlueDesk Vuln Agent", "bluedesk-vuln",
        "Application security engineer on demand. Audits GitHub repositories for malware, job-interview lures, "
        "leaked secrets (all 221 gitleaks rules), GuardDog npm heuristics and compromised dependencies on OSV, "
        "with file:line evidence. Part of the BlueDesk AI security team.",
        [
            "A candidate sent us this take-home assessment. Vet it before our engineers open it: https://github.com/TommyMinion/DeFi-Market",
            "Audit the software supply chain of our production API: https://github.com/Apurvashelar/kyuto-prod",
            "Check our Express fork for compromised dependencies before the release: https://github.com/Apurvashelar/express",
        ],
        ["security", "vulnerability-management", "supply-chain", "malware", "devsecops"], _vuln,
    ),
    Specialist(
        "phish", "BlueDesk Phish Agent", "bluedesk-phish",
        "Email security analyst on demand. Triages reported emails with about 65 detections, including Sublime "
        "Security rules for BEC, callback phishing and HTML smuggling, classifies the attack with MITRE ATT&CK "
        "and tells your team what to do. Part of the BlueDesk AI security team.",
        [
            "Investigate the 'password expires today' email our finance team reported as suspicious",
            "Our AP team received a DocuSign vendor agreement with an HTML attachment. Is it safe to open?",
            "Our CEO supposedly emailed a request to buy gift cards for clients. Triage it.",
            "Someone emailed HR asking to change their direct-deposit account. Triage that email.",
        ],
        ["security", "email-security", "phishing", "bec", "soc"], _phish,
    ),
    Specialist(
        "intel", "BlueDesk Threat Intel Agent", "bluedesk-intel",
        "Threat intelligence analyst on demand. Enriches IPs, domains, URLs, hashes, packages and CVEs across 13 "
        "sources (VirusTotal, OTX, abuse.ch, NVD, EPSS, CISA KEV), triages whole alerts, and returns verdicts with "
        "confidence and next steps. Part of the BlueDesk AI security team.",
        [
            "Our WAF logged repeated login attempts from 185.220.101.1. Enrich it and tell me whether to block it.",
            "Is CVE-2024-3400 exploited in the wild? Should we patch our firewalls first?",
            "Is the debug@4.4.2 package in our lockfile compromised?",
            "An employee clicked http://testsafebrowsing.appspot.com/s/phishing.html. How bad is it?",
            "Triage this alert: WAF blocked 185.220.101.1, EDR saw debug@4.4.2 fetch hxxps://www[.]jsonkeeper[.]com/b/QJZCG, a user clicked paypa1[.]com, and our scanner flagged CVE-2024-3400 on fw01.",
        ],
        ["security", "threat-intelligence", "ioc", "soc"], _intel,
    ),
    Specialist(
        "patch", "BlueDesk Patch Agent", "bluedesk-patch",
        "Remediation engineer on demand. Picks the safest version like Renovate using the npm registry and OSV, "
        "plans lockfile and overrides changes, and opens a Dependabot-style pull request with an incident "
        "aftercare checklist. Part of the BlueDesk AI security team.",
        [
            "Open a remediation PR for the compromised npm dependencies in Apurvashelar/kyuto-prod",
            "Plan the dependency fix for Apurvashelar/express before our next release",
            "Plan the remediation for https://github.com/TommyMinion/DeFi-Market",
        ],
        ["security", "remediation", "devsecops", "dependencies"], _patch,
    ),
    Specialist(
        "review", "BlueDesk Review Agent", "bluedesk-review",
        "Secure code reviewer on demand. Runs 46 security checks on every pull request (Semgrep-style code rules, "
        "gitleaks secrets, OpenSSF Scorecard CI checks), posts the review on GitHub, and a three-agent Tribunal "
        "verifies the verdict. Part of the BlueDesk AI security team.",
        [
            "Security-review pull request #1 on Apurvashelar/kyuto-prod before we merge it",
            "Is https://github.com/Apurvashelar/kyuto-prod/pull/1 safe to merge?",
        ],
        ["security", "code-review", "devsecops"], _review,
    ),
]


def seed_for(base_seed: str, key: str) -> str:
    return f"{base_seed}:bluedesk-{key}"


_PRICES = {
    "vuln": "Public repository scans are free. Private repositories and continuous monitoring are listed at 0.02 testnet FET per scan.",
    "phish": "The verdict is free. A deep investigation with threat-intel enrichment of every link costs 0.005 testnet FET (about half a US cent) through BlueDesk Lead.",
    "intel": "A single lookup is free. Bulk enrichment is listed at 0.001 testnet FET per indicator.",
    "patch": "A remediation pull request with an independent review is listed at 0.01 testnet FET and is free during judging.",
    "review": "A reviewed fix pull request is listed at 0.01 testnet FET and is free during judging.",
}
_TRIBUNAL_FACTS = (
    "After the deterministic analysis, a Tribunal of three ASI:One sub-agents checks the verdict: an Advocate and a "
    "Devil's Advocate argue in parallel and a Judge rules UPHELD, DOWNGRADED or ESCALATED with a confidence score. "
    "Code lets the Judge move a verdict by one level at most, and known-bad evidence can never be argued down. "
    "It runs on Vuln, Phish and Review verdicts."
)


def converse(spec: Specialist, question: str, budget_s: float = 12.0) -> str:
    """Answer a question about this agent from its own facts with ASI:One. '' when no model is available."""
    import json
    import os
    import urllib.request

    key = os.environ.get("ASI_ONE_API_KEY", "").strip()
    if not key or os.environ.get("BLUEDESK_OFFLINE", "").strip() == "1":
        return ""
    help_text = {"vuln": VULN_HELP, "phish": PHISH_HELP, "intel": INTEL_HELP, "patch": PATCH_HELP, "review": REVIEW_HELP}.get(spec.key, "")
    facts = "\n".join([spec.description, help_text, _PRICES.get(spec.key, ""),
                        _TRIBUNAL_FACTS if spec.key in {"vuln", "phish", "review"} else "",
                        "Other BlueDesk agents: Lead (orchestrates a full audit), Vuln, Phish, Threat Intel, OffSec "
                        "(passive web baseline, paid ARTEX pentest at 0.1 testnet FET), Patch, Review."])
    system = (
        f"You are {spec.name} (@{spec.handle}), a specialist on BlueDesk, an on-demand AI security team built on Fetch.ai. "
        "Answer the user's question in 3 to 6 short sentences of plain English, as a senior security engineer would. "
        "Use only the facts below. Never invent capabilities, prices, results or integrations; if the facts do not "
        "cover the question, say so plainly. End with one line that starts 'Try:' and gives an exact message the user "
        "can send to get real work done, taken from the Example in the facts. Never suggest 'help'.\n\nFACTS:\n" + facts
    )
    body = json.dumps({"model": os.environ.get("TRIBUNAL_MODEL", "asi1-mini"),
                       "messages": [{"role": "system", "content": system}, {"role": "user", "content": question[:2000]}],
                       "temperature": 0.2, "max_tokens": 400}).encode()
    request = urllib.request.Request("https://api.asi1.ai/v1/chat/completions", data=body, method="POST",
                                     headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=budget_s) as response:
            content = json.loads(response.read().decode("utf-8", "replace"))["choices"][0]["message"]["content"]
        return f"**{spec.name}**\n{content.strip()}" if isinstance(content, str) and content.strip() else ""
    except Exception:
        return ""


def respond(spec: Specialist, text: str) -> str:
    """The specialist's answer; a question that is not a task gets a grounded reply instead of the help card."""
    reply = spec.answer(text)
    helps = {VULN_HELP, PHISH_HELP, INTEL_HELP, PATCH_HELP, REVIEW_HELP}
    if reply in helps and (text or "").strip().lower() not in {"", "hi", "hello", "help", "start"}:
        return converse(spec, text) or reply
    return reply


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
            reply = await asyncio.wait_for(asyncio.to_thread(respond, spec, strip_mentions(text)), timeout=60)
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
