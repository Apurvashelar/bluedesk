# BlueDesk

![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)

**A security team you can chat with.** Seven AI agents on Fetch.ai help small businesses check suspicious files, emails, links and websites, and fix what they find. Built for the SJSU Fetch-a-thon 2026, Best Use of Fetch.ai.

## Test it in 2 minutes

1. Open [ASI:One](https://asi1.ai).
2. Type one of these in the message box and send it.

| Try this | What you get |
|---|---|
| `@bluedesk-lead help` | What the team can do |
| `@bluedesk-lead I received this repo from someone on LinkedIn, they are willing to pay me to fix the issues. Can I clone and review: https://github.com/paalgyula/react-fe-exam` | A warning that the files are malicious. **Do not open that repository.** |
| `@bluedesk-lead Investigate the 'password expires today' email our finance team reported as suspicious` | A scam verdict with reasons |
| `@bluedesk-lead Our WAF logged repeated login attempts from 185.220.101.1. Enrich it and tell me whether to block it.` | Whether that address is known to be bad |
| `@bluedesk-lead Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target` | One report from the whole team, with a [fix on GitHub](https://github.com/Apurvashelar/kyuto-prod/pulls?q=is%3Apr) |
| `@bluedesk-lead pricing` | Prices, paid in Fetch.ai test money |

Replies can take up to a minute. If nothing appears, reload the page or check the task details panel.

Example chat: [ASI:One shared chat](https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5)

## The agents

| Agent (Agentverse profile) | Handle |
|---|---|
| [Lead (front desk)](https://agentverse.ai/agents/details/agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3/profile) | `@bluedesk-lead` |
| [Vuln (code checker)](https://agentverse.ai/agents/details/agent1qwvyduw8zgx62l98c02jkdtj2e4hhrdnn2t7enpjmmynq7q3cunesah76d5/profile) | `@bluedesk-vuln` |
| [Phish (email checker)](https://agentverse.ai/agents/details/agent1qdqdh9w9v8ge3rhdccectwxs5kxezfharr26khsswack4na4qkp9jnvrh62/profile) | `@bluedesk-phish` |
| [Threat Intel (link checker)](https://agentverse.ai/agents/details/agent1qgksfppv3hc3rtynre2x2g59fvs5u425kysrs8x9jntrs9hqg3he5macrsf/profile) | `@bluedesk-intel` |
| [Patch (fixer)](https://agentverse.ai/agents/details/agent1qdxmfpnyl7chlz8l4k7z8ya4tuhelrpfukndux80y5m2qfg7uw7kgqr6wm4/profile) | `@bluedesk-patch` |
| [Review (second reviewer)](https://agentverse.ai/agents/details/agent1qfuksyk3gys8epzt43z2mt2aruvkmkxaya77qxyz4eqj72mdqqadgl93sj6/profile) | `@bluedesk-review` |
| [OffSec (website tester)](https://agentverse.ai/agents/details/agent1q2qpueudkvks2gpk6a06zrtn3gs5yze647m0drlqenyt08pd7cdyg5ty5rl/profile) | `@bluedesk-offsec-artex` |

The website tester's deep test is paid, runs only on our own approved demo sites, and needs our test machine to be online.

## See the demo

- Slides: [demo/index.html](demo/index.html) (download and open in a browser)
- Video script: [docs/VIDEO_SCRIPT.md](docs/VIDEO_SCRIPT.md)
- Write-up: [docs/WRITEUP.md](docs/WRITEUP.md)
- Demo video: coming soon

## Run the tests

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt pytest
PYTHONPATH=. python3 -m pytest -q
```

## Safety

BlueDesk reads suspicious code without running it. It tests only websites on an approved list, and only after the sentence `I am authorized to test this target`.

<details>
<summary>Developer notes</summary>

Settings are listed in [.env.example](.env.example). `python3 -m bluedesk.bureau` starts the hosted agents, and `python3 -m bluedesk.offsec_worker` starts the website tester next to ARTEX. `scripts/verify_payment.py <tx hash>` checks a payment on the ledger.

## Talk to Lead Agent

```bash
export BLUEDESK_SEED="choose-a-long-random-seed"
PYTHONPATH=. python3 -m bluedesk.lead
```

Leave that process running. Open the Agentverse Inspector link it prints and connect the mailbox. In ASI:One:

1. `check email` for the spoofed phishing fixture
2. `scan repo` for the static tasks.json IOC
3. `check express` for the September 2025 debug pin
4. `yes` (pins the Express fork). Do not send `yes` after `check fixture`; that opens a pull request on the real kyuto-prod repo.
5. `scan kyuto-prod.onrender.com I am authorized to test this target` (one message, or the consent phrase as the next message). Connectivity only. `scanme.nmap.org` stays on the allowlist. `scan kyuto.apurvashelar.me` is the same check once https://kyuto.apurvashelar.me resolves. `scan kyuto-prod` is the owner-owned repo and opens no socket.


</details>
