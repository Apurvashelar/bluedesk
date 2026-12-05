# BlueDesk

![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)

An on-demand AI security team built on Fetch.ai. Seven agents cover vulnerability management, threat intelligence, email security, offensive testing, remediation and secure code review. Ask Lead for a full audit and it runs the whole team from one chat, or hire any specialist directly. Paid services settle on the Payment Protocol.

Built at the SJSU Fetch-a-thon 2026 for the Best Use of Fetch.ai track.

- **Try it in ASI:One:** [shared chat](https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5)
- **Agentverse profile:** [BlueDesk Lead Agent](https://agentverse.ai/agents/details/agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3/profile)
- **Agent address:** `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`
- **Hosted endpoint:** `https://bluedesk-lead.onrender.com/submit`
- **Demo video:** coming soon
- **Slides:** [demo/index.html](demo/index.html), with a [demo runbook](demo/runbook.html) (clone and open in a browser)
- **Write-up:** [docs/WRITEUP.md](docs/WRITEUP.md)

> **Tip for judges:** type in the ASI:One message box, not the To: search. Replies can take 1 to 2 minutes or need a reload. A verdict may appear in ASI:One's task details panel instead of the chat bubble.

## Agents

Seven registered Agentverse agents. Lead and the five specialists (Vuln, Phish, Threat Intel, Patch, Review) run in one uAgents Bureau on Render, each with its own address and chat protocol (`bluedesk/specialists.py`). The OffSec worker is a mailbox agent next to ARTEX. Lead also calls each specialist's skill module under `bluedesk/skills/` to run the full audit.

| Agent | Skill | Built after |
|---|---|---|
| Lead Agent | Routing, the `full audit` pipeline, Payment Protocol seller | |
| Vuln Agent | Read-only GitHub tarball scan: malicious code, North Korean Contagious Interview lures, secrets, npm pins checked against live OSV | GuardDog, Socket.dev, BeaverTail YARA, gitleaks |
| Phish Agent | Email forensics: auth results, spoofing, lookalikes, links, attachments, lure/sentiment score, MITRE T1566; paid tier adds intel enrichment | eml_analyzer, Sublime rules |
| Threat Intel Agent | Concurrent lookups across VirusTotal, urlscan.io, AbuseIPDB, OTX, URLhaus, ThreatFox, MalwareBazaar, Safe Browsing, OSV, and RDAP | IntelOwl, Cortex, msticpy |
| OffSec Agent | Consent-gated passive web baseline with an A–F grade; paid ARTEX autonomous pentest through the worker | OWASP ZAP baseline, Mozilla Observatory, nuclei |
| Patch Agent | Remediation PR with exact pins, advisories, and an aftercare checklist | Dependabot, Renovate |
| Review Agent | Separate review of the real PR diff, posted to GitHub | danger.js, reviewdog |

## Demos

Send these to `@bluedesk-lead` in ASI:One.

1. **A job offer that is malware.** `I received this repo from someone on LinkedIn, they are willing to pay me to fix the issues. Can I clone and review: https://github.com/paalgyula/react-fe-exam`. Vuln returns MALICIOUS with the folder-open VS Code task and the remote code loader at file:line. It reads a tarball and never runs it. Do not open that repository.
2. **One prompt, the whole team.** `Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target`. Vuln flags chalk 5.6.1 and debug 4.4.2 (the September 2025 npm hijack). Threat Intel confirms both on OSV. OffSec grades the live site. Patch opens a [fix pull request](https://github.com/Apurvashelar/kyuto-prod/pulls?q=is%3Apr) and Review posts its verdict on it. Send `details patch` or `details review` for each agent's work.
3. **Phishing.** `Investigate the 'password expires today' email our finance team reported as suspicious` gives a free verdict. `phish scan sample` charges 0.005 testnet FET and adds threat-intel enrichment.
4. **Paid pentest.** `deep scan kyuto-prod.onrender.com I am authorized to test this target` charges 0.1 testnet FET and sends an ARTEX run to the OffSec worker.

## Payments

Lead sells through the Fetch.ai Payment Protocol on the Dorado testnet: RequestPayment, CommitPayment, a ledger check, then CompletePayment. It rejects a reused transaction, an underpayment and the wrong wallet. Check any payment yourself:

```bash
python3 scripts/verify_payment.py 1866959FB1D1E794D1E9CD4A68E354AD7B35306507B83523652B249020A7081C
```

## Architecture

```mermaid
flowchart LR
    U[User / judge] --> A[ASI:One chat]
    A -->|Agent Chat Protocol| AV[Agentverse]
    AV --> L[Lead Agent on Render]
    L --> V[Vuln: repo tarball + OSV]
    L --> TI[Threat Intel: VT, urlscan, abuse.ch, OTX, GSB, OSV, RDAP]
    L --> H[Phish: email forensics]
    L --> O[OffSec: passive baseline]
    L --> P[Patch: fix PR] --> R[Review: PR review on GitHub]
    L -->|Payment Protocol, Dorado FET| U
    L -->|DeepScanRequest over mailbox| W[OffSec worker] --> X[ARTEX]
```

Configuration lives in `.env.example`: free API keys, `GITHUB_TOKEN`, and `PHISH_FET_AMOUNT`.

## Authorized testing only

OffSec Agent refuses unless the message contains `I am authorized to test this target`. The free `scan` allowlist is scanme.nmap.org, kyuto-prod.onrender.com, and kyuto.apurvashelar.me. Deep scan (paid ARTEX) does **not** accept scanme.nmap.org; it covers only kyuto-prod.onrender.com and kyuto.apurvashelar.me. The free `scan` is a passive, OWASP ZAP baseline-style check (TCP 80/443, TLS certificate and protocol, security headers, cookie flags, and a short list of safe exposure probes) with a Mozilla Observatory-style grade. It uses only HEAD/GET, at most 20 requests at about 5 per second inside 15 seconds, sends no exploit payloads, does no fuzzing or login attempts, and allows at most 3 scans per minute. On scanme.nmap.org it stops at TCP, TLS, and a header GET of `/`.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. python3 -m unittest
```

Configuration lives in [.env.example](.env.example). `scripts/set_keys.sh` saves API keys to the git-ignored `.env` without echoing them. A source without a key shows as "not configured". `PYTHONPATH=. python3 -m bluedesk.bureau` starts Lead and the specialists.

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

## Paid ARTEX pentest

Lead on Render cannot reach a private ARTEX install, so a mailbox worker runs next to ARTEX and only makes outbound connections to Agentverse. Set `OFFSEC_SEED`, `LEAD_AGENT_ADDRESS`, `ARTEX_URL`, `ARTEX_USER` and `ARTEX_PASSWORD` (or `ARTEX_TOKEN`) in `.env`, then:

```bash
PYTHONPATH=. python3 -m bluedesk.offsec_worker
```

Put the address it prints in Lead's `OFFSEC_WORKER_ADDRESS`. A buyer with a funded Dorado wallet sets `BUYER_SEED` and `LEAD_ADDRESS` and runs:

```bash
PYTHONPATH=. python3 scripts/pay_service.py --message "deep scan kyuto-prod.onrender.com I am authorized to test this target"
PYTHONPATH=. python3 scripts/artex_task.py   # read-only view of the newest ARTEX task
```

Deep scan accepts only `kyuto-prod.onrender.com` and `kyuto.apurvashelar.me`.

## More

- [docs/VIDEO_SCRIPT.md](docs/VIDEO_SCRIPT.md): the demo video script
- [docs/SKILLS.md](docs/SKILLS.md): what was adapted from the Fetch examples
- [agentverse/](agentverse): the Agentverse profile of each agent
