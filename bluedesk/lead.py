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
from bluedesk import panel

NAME = "Lead Agent"
ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "package.json"
EXPRESS_FIXTURE = ROOT / "fixtures" / "express-compromised" / "package.json"
EXPRESS_PACKAGE_URL = "https://raw.githubusercontent.com/Apurvashelar/express/master/package.json"
REPO_FIXTURE = ROOT / "tests" / "fixtures" / "react-fe-exam" / ".vscode" / "tasks.json"
EMAIL_FIXTURE = ROOT / "tests" / "fixtures" / "verify-account.eml"
GREETING = (
    "BlueDesk is your on-demand AI security team: vulnerability management, threat intelligence, email security, "
    "offensive testing, remediation and secure code review, in one chat.\n\n"
    "**What you can ask**\n"
    "- Phish Agent: paste a raw email or a link for a verdict. Example: `check email`\n"
    "- Phish Agent, paid: full investigation with threat intel (0.005 testnet FET). Example: `phish scan sample`\n"
    "- Vuln Agent: scan a GitHub repo for malware, fake job-test lures and bad npm pins. Example: `scan repo github.com/owner/repo`\n"
    "- Threat Intel Agent: look up a URL, domain, IP, hash or package. Example: `intel debug@4.4.2`\n"
    "- OffSec Agent: passive web baseline of an allowlisted host. Example: `scan <host> I am authorized to test this target`\n"
    "- OffSec Agent, paid: ARTEX autonomous pentest. Example: `deep scan <host> I am authorized to test this target`\n"
    "- Patch Agent and Review Agent: open and review a fix PR. Example: `check express`, then `yes`\n"
    "- Lead Agent: run every agent in one go. Example: `full audit Apurvashelar/kyuto-prod I am authorized to test this target`\n\n"
    "Send `pricing` for prices or `help` to see this menu again."
)


def converse(question: str, budget_s: float = 12.0) -> str:
    """A grounded answer to a question that is not a task. '' when no model is available."""
    import json as _json

    key = os.environ.get("ASI_ONE_API_KEY", "").strip()
    if not key or os.environ.get("BLUEDESK_OFFLINE", "").strip() == "1":
        return ""
    from bluedesk.specialists import _TRIBUNAL_FACTS

    system = (
        "You are BlueDesk Lead (@bluedesk-lead), the coordinator of BlueDesk, an on-demand AI security team built on "
        "Fetch.ai. Answer the user's question in 3 to 6 short sentences of plain English, as a security lead would. "
        "Use only the facts below. Never invent capabilities, compliance certifications, prices, customers or results; "
        "if the facts do not cover it, say so plainly and say what BlueDesk can do instead. End with one line that "
        "starts 'Try:' and gives one exact task message, for example 'Run a full security audit of Apurvashelar/kyuto-prod. "
        "I am authorized to test this target' or 'Is it safe to open https://github.com/TommyMinion/DeFi-Market?'. "
        "Never suggest 'help' or 'pricing' as the Try line.\n\nFACTS:\n"
        + TEAM_OVERVIEW + "\n" + PRICING + "\n" + _TRIBUNAL_FACTS + "\n" + GREETING
    )
    body = _json.dumps({"model": os.environ.get("TRIBUNAL_MODEL", "asi1-mini"),
                        "messages": [{"role": "system", "content": system}, {"role": "user", "content": question[:2000]}],
                        "temperature": 0.2, "max_tokens": 450}).encode()
    request = urllib.request.Request("https://api.asi1.ai/v1/chat/completions", data=body, method="POST",
                                     headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=budget_s) as response:
            content = _json.loads(response.read().decode("utf-8", "replace"))["choices"][0]["message"]["content"]
        return f"**BlueDesk Lead**\n{content.strip()}" if isinstance(content, str) and content.strip() else ""
    except Exception:
        return ""


def respond(session: "Session", text: str) -> tuple[str, bool]:
    """handle_text, but a question that only reached the menu gets a grounded answer instead."""
    from bluedesk.specialists import strip_mentions

    asked = strip_mentions(text).strip().lower()
    if asked.startswith("details"):
        saved = session.audit_details or {}
        key = asked[len("details"):].strip(" :")
        if key in saved:
            return saved[key], False
        return "Send `details vuln`, `details intel`, `details offsec`, `details patch` or `details review` after a full audit.", False
    reply, end = handle_text(session, text)
    if reply.endswith(GREETING) and asked not in {"", "hi", "hello", "start", "help", "menu"}:
        return (converse(text) or reply), end
    return reply, end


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
    audit_target: str = ""
    audit_consent: bool = False
    pending_phish: str = ""
    phish_action: str = ""
    audit_details: dict | None = None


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
    if lowered.startswith(("full audit", "audit ", "phish", "analyze email", "scan repo ")) or "github.com/" in lowered:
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
    from bluedesk.specialists import strip_mentions

    raw = strip_mentions(text).strip()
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
    session.audit_target = ""
    session.phish_action = ""
    session.pending_phish = ""
    if lowered in {"hi", "hello", "start", "help"}:
        return prefix + GREETING, False
    routed = _route_enterprise(session, raw, lowered)
    if routed is not None:
        return prefix + routed[0], routed[1]
    if lowered == "ping":
        build = os.environ.get("RENDER_GIT_COMMIT", "")[:7]
        return prefix + "Lead Agent: pong" + (f" (build {build})" if build else ""), True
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
            prefix + (
                f"**OffSec Agent: payment required for an ARTEX autonomous pentest of `{host}`.**\n"
                "- Target check: allowlisted, consent recorded.\n"
                "- Price: 0.1 testnet FET on Fetch.ai Dorado, sent as a Payment Protocol RequestPayment to your agent.\n"
                "- After payment: Lead verifies the transaction on the ledger and dispatches the job to the OffSec worker, "
                "which runs ARTEX in its own Docker sandbox and approves only allowlisted targets.\n"
                "- Report: findings come back to this chat when the run finishes.\n\n"
                "Pay from any wallet agent that speaks the Fetch.ai Payment Protocol. The request expires in 5 minutes."
            ),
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


# Paid demo sample: carries the Google Safe Browsing test URL, so live VirusTotal / Safe Browsing / OTX hits show.
PHISH_SAMPLE = EMAIL_FIXTURE


def _github_target(raw: str) -> str:
    for token in raw.split():
        if "github.com/" in token.lower() or token.lower().startswith("git@github.com:"):
            return token.strip("<>()[],.;")
    return ""


def _intel_enrich():
    from bluedesk.skills.intel_sources import enrich_lines

    return enrich_lines


def _route_enterprise(session: Session, raw: str, lowered: str) -> tuple[str, bool] | None:
    """New multi-agent routes. None means fall through to the original commands."""
    from bluedesk.orchestrator import audit_intro, audit_target

    if lowered in {"pricing", "price", "prices", "plans", "plan"}:
        return PRICING, True
    if any(word in lowered for word in ("what does it cost", "pricing", "what do you cover", "your security team cover")):
        return TEAM_OVERVIEW + "\n\n" + PRICING, True
    natural_audit = "audit" in lowered and "\n" not in raw and audit_target(raw)[0] and not lowered.startswith(
        ("scan", "check repo", "intel", "deep scan"))
    if lowered.startswith("full audit") or lowered.startswith("audit ") or natural_audit:
        target, consent = audit_target(raw)
        if not target:
            return "Lead Agent: name a repository. Send `full audit <github repo> I am authorized to test this target`.", False
        session.audit_target = target
        session.audit_consent = consent
        return audit_intro(target, consent), False
    if lowered.startswith("phish scan") or lowered.startswith("paid phish"):
        body = raw.split(maxsplit=2)[2] if len(raw.split(maxsplit=2)) == 3 else ""
        if body.strip().lower() in {"", "sample"}:
            body = PHISH_SAMPLE.read_text() if PHISH_SAMPLE.exists() else EMAIL_FIXTURE.read_text()
        session.pending_phish = body
        session.phish_action = "request_payment"
        return (
            "**Phish Agent: deep investigation queued.** The price is 0.005 testnet FET (about half a US cent) per email. "
            "After payment, we run header forensics, link and attachment extraction, lure analysis, and threat-intel "
            "enrichment of every URL, domain and hash.",
            False,
        )
    if lowered.startswith("scan repo ") or lowered.startswith("check repo "):
        return panel.repo(raw.split(maxsplit=2)[2]), True
    # Explicit commands keep their own agent even when the argument is a GitHub link.
    if lowered.startswith(("intel", "threat intel", "deep scan", "scan ", "scan findings")):
        return None
    from bluedesk.skills.phish_analysis import looks_like_email

    if lowered.startswith("analyze email") or lowered.startswith("phish "):
        body = raw.split(maxsplit=1)[1] if lowered.startswith("phish ") else raw[len("analyze email"):]
        return panel.phish(body.strip()) + _PHISH_UPSELL, True
    # A pasted email is an email even if it links to GitHub (footer, or a GitHub-impersonation phish).
    if "\n" in raw and looks_like_email(raw):
        return panel.phish(raw) + _PHISH_UPSELL, True
    from bluedesk.specialists import extract_iocs, phish_sample

    if "email" in lowered and any(w in lowered for w in ("reported", "investigate", "triage", "suspicious", "received")):
        sample = phish_sample(raw)
        if sample:
            return panel.phish(sample) + _PHISH_UPSELL, True
    target = _github_target(raw)
    if target:
        return panel.repo(target), True
    if " " in raw and any(w in lowered for w in ("enrich", "block", "indicator", "logs", "logged", "clicked", "lockfile", "ioc",
                                            "cve-", "exploited", "alert", "triage this")):
        if extract_iocs(raw):
            from bluedesk.specialists import _intel as intel_answer

            return intel_answer(raw), True
    return None


TEAM_OVERVIEW = (
    "**BlueDesk: your on-demand AI security team**\n"
    "- **Vulnerability management** (Vuln Agent): audits repositories for malware, job-interview lures, leaked secrets (all 221 gitleaks rules), GuardDog npm heuristics and compromised dependencies on OSV.\n"
    "- **Email security** (Phish Agent): about 65 detections, including Sublime Security rules for BEC, callback phishing and HTML smuggling, with MITRE ATT&CK classification.\n"
    "- **Threat intelligence** (Threat Intel Agent): IPs, domains, URLs, hashes, packages and CVEs across 13 sources, including VirusTotal, NVD, FIRST EPSS and the CISA exploited-vulnerabilities catalog. Triages whole alerts.\n"
    "- **Offensive testing** (OffSec Agent): external recon with OWASP ZAP baseline rules, nuclei exposure checks and email-domain posture, plus a paid ARTEX autonomous pentest on authorized hosts.\n"
    "- **Remediation** (Patch Agent): Renovate-style safe versions, lockfile and overrides plans, and Dependabot-style pull requests.\n"
    "- **Secure code review** (Review Agent): 46 security checks per pull request, posted on GitHub.\n"
    "A three-agent Tribunal (Advocate, Devil's Advocate, Judge) checks every Vuln, Phish and Review verdict. "
    "Lead runs all of them in one request: `Run a full security audit of <owner/repo>. I am authorized to test this target`."
)


PRICING = (
    "**Lead Agent: BlueDesk pricing**\n\n"
    "Each agent is a priced service on Agentverse. Payment uses Dorado testnet FET through the Payment Protocol.\n"
    "- Phish Agent: verdict free. Deep investigation with threat-intel enrichment costs 0.005 FET per email (about half a cent). [paywall live]\n"
    "- OffSec Agent: passive web baseline free. ARTEX autonomous pentest costs 0.1 FET per allowlisted host. [paywall live]\n"
    "- Threat Intel Agent: single lookup free. Bulk enrichment costs 0.001 FET per indicator.\n"
    "- Vuln Agent: public repo scan free. Private repo and continuous monitoring cost 0.02 FET per scan.\n"
    "- Patch Agent and Review Agent: remediation PR with independent review costs 0.01 FET per PR.\n"
    "- Lead Agent: full audit orchestration is free in this demo.\n\n"
    "Only the two [paywall live] services charge today. The rest are free for judges."
)

_PHISH_UPSELL = ("\n\nWant every link and hash checked against live threat-intel feeds? "
                 "Send `phish scan <email>` (0.005 testnet FET).")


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
    "Your on-demand AI security team. Seven agents cover vulnerability management, threat intelligence, "
    "email security, offensive testing, remediation and secure code review. Hire one specialist or run a "
    "full audit from one chat, and pay per task."
)


STARTER_PROMPTS = [
    "Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target",
    "A candidate sent us this take-home assessment. Is it safe for our engineers to open? https://github.com/TommyMinion/DeFi-Market",
    "Investigate the 'password expires today' email our finance team reported as suspicious",
    "Our WAF logged repeated login attempts from 185.220.101.1. Enrich it and tell me whether to block it.",
    "What does your security team cover, and what does it cost?",
]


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
        metadata={"categories": ["security"], "tags": ["security", "npm", "phishing", "supply-chain", "threat-intel", "pentest", "payments"], "is_public": "True"},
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


async def maybe_request_phish_scan(ctx: Context, sender: str, session: Session) -> None:
    if session.phish_action != "request_payment" or not session.pending_phish:
        return
    body = session.pending_phish
    session.phish_action = ""
    session.pending_phish = ""
    from bluedesk.payment import request_service_payment

    await request_service_payment(ctx, sender, "phish_deep_scan", {"raw": body[:200_000]})


async def run_full_audit(ctx: Context, sender: str, session: Session) -> None:
    """One consolidated report: ASI:One merges a turn's messages into one bubble, newest first."""
    import asyncio

    from bluedesk.orchestrator import consolidated_report

    if not session.audit_target:
        return
    target, consent = session.audit_target, session.audit_consent
    session.audit_target = ""
    session.audit_consent = False
    try:
        report, details = await asyncio.wait_for(asyncio.to_thread(consolidated_report, target, consent), timeout=150)
        session.audit_details = details
    except Exception as exc:
        ctx.logger.error(f"audit failed: {type(exc).__name__}")
        report = f"**Lead Agent: the audit of `{target}` did not finish** ({type(exc).__name__}). Send the request again."
    await ctx.send(sender, create_text_chat(report))


async def _on_phish_paid(ctx: Context, sender: str, payload: dict) -> None:
    import asyncio

    from bluedesk.orchestrator import phish_paid_report

    await ctx.send(sender, create_text_chat("Phish Agent: payment verified. Investigating: headers, links, attachments, lure analysis, threat intel..."))
    report = await asyncio.to_thread(phish_paid_report, str(payload.get("raw") or ""))
    await asyncio.sleep(1.5)
    await ctx.send(sender, create_text_chat(report, end_session=True))


def register_paid_services() -> None:
    from bluedesk.payment import phish_service, register_service

    register_service(phish_service(_on_phish_paid))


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
    import asyncio

    try:
        reply, end = await asyncio.wait_for(asyncio.to_thread(respond, session, text), timeout=60)
    except asyncio.TimeoutError:
        reply, end = "Lead Agent: that took longer than 60 seconds. Try again in a minute.", True
    except Exception as exc:  # the chat must always get an answer
        ctx.logger.exception("handle_text failed")
        reply, end = f"Lead Agent: something failed while handling that ({type(exc).__name__}). Send `help` to see what works.", True
    await maybe_request_deep_scan(ctx, sender, session)
    await maybe_request_phish_scan(ctx, sender, session)
    if session.audit_target:
        await run_full_audit(ctx, sender, session)  # the report is the only message; the ack already went out
        return
    await ctx.send(sender, create_text_chat(reply, end_session=end))


@chat_proto.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    return


def main() -> None:
    from bluedesk.payment import set_agent_wallet

    agent = build_agent()
    register(agent)
    register_paid_services()
    set_agent_wallet(agent.wallet)
    endpoint = agent_endpoint()
    team = []
    if endpoint and os.environ.get("BLUEDESK_BUREAU", "1") != "0":
        from bluedesk import specialists

        team = specialists.build(agent_seed())

    @agent.on_event("startup")
    async def _agentverse(ctx: Context):
        import asyncio

        try:
            if await asyncio.to_thread(register_with_agentverse):
                ctx.logger.info(f"Registered {AGENTVERSE_NAME} on Agentverse at {endpoint}")
        except Exception as exc:  # registration must never stop the agent
            ctx.logger.error(f"Agentverse registration failed: {exc}")
        if team:
            from bluedesk import specialists

            for spec, member, seed in team:
                try:
                    if await asyncio.to_thread(specialists.register_profile, spec, seed, endpoint):
                        ctx.logger.info(f"Registered {spec.name} ({member.address}) as @{spec.handle}")
                except Exception as exc:
                    ctx.logger.error(f"Agentverse registration failed for {spec.name}: {exc}")

    if not team:
        agent.run()
        return
    from uagents import Bureau

    port = int(os.environ.get("PORT") or os.environ.get("BLUEDESK_PORT", "8091"))
    bureau = Bureau(port=port, endpoint=[endpoint])
    bureau.add(agent)
    for _spec, member, _seed in team:
        bureau.add(member)
    bureau.run()


if __name__ == "__main__":
    main()
