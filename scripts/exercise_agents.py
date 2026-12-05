"""Send each BlueDesk agent its enterprise scenarios over the Chat Protocol and print the first line of each reply.

One client agent (mailbox, like scripts/pay_service.py) talks to every agent at once, one message in flight
per agent. Use it as a live smoke test after a deploy.

  BUYER_SEED=... AGENTVERSE_API_KEY=... python scripts/exercise_agents.py [--only vuln,intel] [--gap 15]
"""

from __future__ import annotations

import argparse
import asyncio
import os
import pathlib
from datetime import datetime, timezone
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import ChatAcknowledgement, ChatMessage, TextContent, chat_protocol_spec

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "phish"

ADDRESSES = {
    "lead": "agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3",
    "vuln": "agent1qwvyduw8zgx62l98c02jkdtj2e4hhrdnn2t7enpjmmynq7q3cunesah76d5",
    "phish": "agent1qdqdh9w9v8ge3rhdccectwxs5kxezfharr26khsswack4na4qkp9jnvrh62",
    "intel": "agent1qgksfppv3hc3rtynre2x2g59fvs5u425kysrs8x9jntrs9hqg3he5macrsf",
    "patch": "agent1qdxmfpnyl7chlz8l4k7z8ya4tuhelrpfukndux80y5m2qfg7uw7kgqr6wm4",
    "showcase": "agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3",
    "review": "agent1qfuksyk3gys8epzt43z2mt2aruvkmkxaya77qxyz4eqj72mdqqadgl93sj6",
}


def _eml(name: str) -> str:
    return (FIXTURES / name).read_text()


SCENARIOS: dict[str, list[str]] = {
    "lead": [
        "What does your security team cover, and what does it cost?",
        "A candidate sent us this take-home assessment. Is it safe for our engineers to open? https://github.com/TommyMinion/DeFi-Market",
        "Investigate the 'password expires today' email our finance team reported as suspicious",
        "Our WAF logged repeated login attempts from 185.220.101.1. Enrich it and tell me whether to block it.",
        "Our CEO supposedly emailed a request to buy gift cards for clients. Triage that email.",
        "Our AP team received a DocuSign vendor agreement email with an HTML attachment. Investigate it.",
        "paypa1.com showed up in our mail gateway logs. Enrich it.",
        "check repo https://github.com/Apurvashelar/express",
        "help",
        "Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target",
    ],
    "vuln": [
        "A candidate sent us this take-home assessment. Vet it before our engineers open it: https://github.com/TommyMinion/DeFi-Market",
        "Audit the software supply chain of our production API: https://github.com/Apurvashelar/kyuto-prod",
        "Check our Express fork for compromised dependencies before the release: https://github.com/Apurvashelar/express",
        "We are adopting chalk in our CLI. Vet https://github.com/chalk/chalk",
        "Vendor due diligence: audit https://github.com/debug-js/debug",
        "Is https://github.com/sindresorhus/is-plain-obj safe to add as a dependency?",
        "Review the supply chain of https://github.com/expressjs/cors before we upgrade",
        "Scan https://github.com/jonschlinkert/kind-of for leaked secrets and malicious code",
        "Audit https://github.com/isaacs/once before our SOC 2 review",
        "What do you check in a repository?",
    ],
    "phish": [
        "Investigate the 'password expires today' email our finance team reported as suspicious",
        "Our AP team received a DocuSign vendor agreement with an HTML attachment. Is it safe to open?",
        "Our CEO supposedly emailed a request to buy gift cards for clients. Triage it.",
        "Marketing forwarded this newsletter. Is it legitimate?",
        "Is http://testsafebrowsing.appspot.com/s/phishing.html a phishing link?",
        _eml("m365_credential_harvest.eml"),
        _eml("docusign_html_attachment.eml"),
        _eml("ceo_giftcard_bec.eml"),
        _eml("clean_newsletter.eml"),
        "What do you check in a reported email?",
    ],
    "intel": [
        "Our WAF logged repeated login attempts from 185.220.101.1. Enrich it and tell me whether to block it.",
        "Is the debug@4.4.2 package in our lockfile compromised?",
        "paypa1.com showed up in our mail gateway logs. What do we know about it?",
        "An employee clicked http://testsafebrowsing.appspot.com/s/phishing.html. How bad is it?",
        "EDR flagged a file with MD5 44d88612fea8a8f36de82e1278abb02f. What is it?",
        "Is chalk@5.6.1 in our build safe?",
        "Our firewall shows outbound DNS to 8.8.8.8. Anything known about it?",
        "Check ua-parser-js@0.7.29 from an old lockfile",
        "Enrich malware.wicar.org from our proxy logs",
        "What indicators can you enrich?",
    ],
    "patch": [
        "Open a remediation PR for the compromised npm dependencies in Apurvashelar/kyuto-prod",
        "Plan the dependency fix for Apurvashelar/express before our next release",
        "Plan the remediation for https://github.com/TommyMinion/DeFi-Market",
        "Plan the dependency fix for chalk/chalk",
        "Plan the dependency fix for debug-js/debug",
        "Plan the remediation for expressjs/cors",
        "Plan the dependency fix for isaacs/once",
        "Plan the dependency fix for jonschlinkert/kind-of",
        "Plan the dependency fix for sindresorhus/is-plain-obj",
        "What does a remediation PR from you include?",
    ],
    # The ASI:One showcase conversations, in order, sent to Lead.
    "showcase": [
        "I am the only engineer at a 6-person fintech. What does your security team cover, and what does it cost?",
        "I received this repo from someone on LinkedIn, they are willing to pay me to fix the issues. Can I clone and review: https://github.com/paalgyula/react-fe-exam",
        "My teammate already opened that repo in VS Code yesterday. The task fetched https://www.jsonkeeper.com/b/QJZCG. Enrich that indicator and tell me what to do.",
        "Investigate the 'password expires today' email our finance team reported as suspicious",
        "An employee clicked the link in that email: http://testsafebrowsing.appspot.com/s/phishing.html. Enrich it and tell me how bad it is.",
        "Our CEO supposedly emailed our office manager asking for gift cards for clients. Triage that email before she replies.",
        "Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target",
    ],
    "review": [
        "Security-review pull request #1 on Apurvashelar/kyuto-prod before we merge it",
        "Is https://github.com/Apurvashelar/kyuto-prod/pull/1 safe to merge?",
        "What does your secure code review cover?",
        "How does the Tribunal check your verdict?",
        "Can you review a pull request in a private repository?",
        "What do you need from me to review a pull request?",
        "Which security checks do you run on a diff?",
        "Do you post the review on GitHub?",
        "How long does a review take?",
        "What happens after you request changes?",
    ],
}


def _chat(text: str) -> ChatMessage:
    return ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=[TextContent(type="text", text=text)])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", default="", help="Comma-separated agent keys (default: all).")
    parser.add_argument("--gap", type=float, default=15.0, help="Seconds between messages to one agent.")
    parser.add_argument("--full", action="store_true", help="Print whole replies.")
    parser.add_argument("--reply-timeout", type=float, default=150.0)
    args = parser.parse_args()
    keys = [k for k in (args.only.split(",") if args.only else [k for k in SCENARIOS if k != "showcase"]) if k in SCENARIOS]

    seed = os.environ.get("BUYER_SEED", "").strip()
    if not seed:
        raise SystemExit("Set BUYER_SEED.")
    port = int(os.environ.get("BUYER_PORT", "8093"))
    agent = Agent(name="bluedesk-exerciser", seed=seed, port=port, mailbox=True, network="testnet")
    proto = Protocol(spec=chat_protocol_spec)
    replies: dict[str, asyncio.Queue] = {}

    def log(text: str) -> None:
        print(f"[{datetime.now(timezone.utc):%H:%M:%S}] {text}", flush=True)

    async def drive(ctx: Context, key: str) -> None:
        address = ADDRESSES[key]
        for index, message in enumerate(SCENARIOS[key], 1):
            while not replies[address].empty():
                replies[address].get_nowait()
            log(f"{key} {index}/{len(SCENARIOS[key])} -> {message.splitlines()[0][:90]}")
            await ctx.send(address, _chat(message))
            try:
                reply = await asyncio.wait_for(replies[address].get(), timeout=args.reply_timeout)
                log(f"{key} {index} <- " + (reply.strip() if args.full else reply.strip().splitlines()[0][:140]))
            except asyncio.TimeoutError:
                log(f"{key} {index} <- (no reply in {args.reply_timeout:.0f}s)")
            await asyncio.sleep(args.gap if "audit" not in message.lower() else 90)

    @agent.on_event("startup")
    async def startup(ctx: Context):
        for key in keys:
            replies[ADDRESSES[key]] = asyncio.Queue()
        api_key = os.environ.get("AGENTVERSE_API_KEY", "").strip()
        if api_key:
            import json
            import urllib.request

            body = json.dumps({"user_token": api_key, "agent_type": "mailbox"}).encode()
            request = urllib.request.Request(f"http://127.0.0.1:{port}/connect", data=body,
                                             headers={"Content-Type": "application/json"}, method="POST")
            await asyncio.sleep(2)
            try:
                status = await asyncio.to_thread(lambda: urllib.request.urlopen(request, timeout=30).status)
                log(f"mailbox connect HTTP {status}")
            except Exception as exc:
                log(f"mailbox connect failed: {type(exc).__name__}")
        await asyncio.sleep(20)

        async def run_all() -> None:
            await asyncio.gather(*(drive(ctx, key) for key in keys))
            log("all scenarios sent")
            await asyncio.sleep(30)
            os._exit(0)

        asyncio.create_task(run_all())

    @proto.on_message(ChatMessage)
    async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
        await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id))
        text = " ".join(item.text for item in msg.content if getattr(item, "type", None) == "text")
        if sender in replies and text.strip():
            replies[sender].put_nowait(text)

    @proto.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        pass

    agent.include(proto, publish_manifest=True)
    agent.run()


if __name__ == "__main__":
    main()
