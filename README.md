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

1. **One prompt, every agent.** `full audit Apurvashelar/kyuto-prod I am authorized to test this target`. Vuln flags chalk 5.6.1 and debug 4.4.2 (the September 2025 npm hijack). Threat Intel confirms both on OSV. OffSec grades the live deployment. Patch opens [the fix PR](https://github.com/Apurvashelar/kyuto-prod/pull/1). Review posts its verdict on that PR.
2. **North Korean fake job-test repo.** `is https://github.com/TommyMinion/DeFi-Market safe to open?` This is a live Contagious Interview lure named by [NVISO Labs](https://blog.nviso.eu/2025/11/13/contagious-interview-actors-now-utilize-json-storage-services-for-malware-delivery/). Vuln returns MALICIOUS with the decoded jsonkeeper stager and the `Function.constructor` loader at file:line, read from a tarball and never run.
3. **Phishing for half a cent.** `check email` or `analyze email <raw email>` gives a free verdict. `phish scan sample` charges 0.005 testnet FET and adds threat-intel enrichment.
4. **Paid pentest.** `deep scan kyuto.apurvashelar.me I am authorized to test this target` charges 0.1 testnet FET and dispatches an ARTEX run to the OffSec worker.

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
PYTHONPATH=. python3 scripts/print_pins.py
PYTHONPATH=. python3 -m unittest
```

`print_pins.py` reads `fixtures/package.json` (chalk 5.6.1, debug 4.4.2). It does not run `npm install`.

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

## Demo scenarios

`check express` fetches `package.json` from the public Express fork over HTTPS and, on any error, uses `fixtures/express-compromised/package.json`. That tree pins `debug@4.4.2` (`MAL-2025-46974`, `GHSA-4x49-vf9v-38px`). Vuln Agent flags it, Review Agent re-checks, and Patch Agent pins `debug` to `4.4.1`. Do not `npm install` or run that fork. `check fixture` is still the chalk@5.6.1 path, and a `yes` immediately after it opens the pin pull request on Apurvashelar/kyuto-prod. The demo above sends `yes` only after `check express`.

`scan repo` asks Vuln Agent to read the local tasks.json fixture and flag the folder-open pattern. It does not clone or execute a remote repo. `check email` asks Phish Agent to score the local spoofed mail. The link is the Safe Browsing test URL, matched from a local IOC set, so the malicious verdict does not need a network call.

`python3 -m bluedesk.bureau` starts the same Lead Agent process.

Patch Agent's default `GITHUB_REPO` is `Apurvashelar/kyuto-prod`. Set the variable only to point the pin pull request somewhere else. OffSec Agent's connectivity allowlist is `scanme.nmap.org`, `kyuto-prod.onrender.com` (https://kyuto-prod.onrender.com), and `kyuto.apurvashelar.me`. `scan kyuto-prod` still acknowledges the repo and opens no socket.

## Secrets Lead Agent does not have yet

| Variable | Used by | If it is missing |
| --- | --- | --- |
| `GITHUB_TOKEN` | Patch Agent | The pin text still prints. No pull request is opened. |
| `GITHUB_REPO` | Patch Agent | Defaults to `Apurvashelar/kyuto-prod`. Set `OWNER/REPO` to override. |
| `EXPRESS_REPO` | Patch Agent | Defaults to `Apurvashelar/express`. `yes` after `check express` opens `bluedesk/pin-debug` against `master`. |
| `GMAIL_ADDRESS` and `GMAIL_APP_PASSWORD` | Phish Agent inbox | `python3 -m bluedesk.phish` exits with that message. Chat link checks still work. |
| `VIRUSTOTAL_API_KEY` | Phish Agent | The reply says VirusTotal Public API was not called. |
| `URLSCAN_API_KEY` | Phish Agent | The reply says urlscan.io was not called. |
| `BLUEDESK_JUICE_SHOP` | OffSec Agent | Optional extra host for a baseline. The built-in connectivity allowlist already includes scanme.nmap.org, kyuto-prod.onrender.com, and kyuto.apurvashelar.me. |
| A funded Dorado wallet | OffSec deep scan | `deep scan <host>` requests `FIXED_FET_AMOUNT` (default 0.1) on Dorado stable-testnet. Verification stays false until the transfer is visible. |
| `OFFSEC_WORKER_ADDRESS` | Lead Agent | Deep scan says the worker is offline and does not request payment. |
| `ARTEX_URL` and `ARTEX_TOKEN` | OffSec, on a process that can reach ARTEX | Free `scan` stays the connectivity check. `scan findings <task-id>` needs these too. |

## ARTEX

`scan <host>` stays the connectivity check unless `ARTEX_URL` and `ARTEX_TOKEN` are both set. Then an allowlisted host with consent is handed to ARTEX instead, and the reply includes `say: scan findings <task-id>`. `ARTEX_LLM_PROFILE_ID` defaults to 1. `scan findings <task-id>` prints the task status, the critical/high/medium/low counts, and the top 5 titles.

Lead on Render cannot reach the private ARTEX box. The paid `deep scan <host>` (same consent phrase, in one message or the next) checks the allowlist, requests FET, and dispatches a worker that runs next to ARTEX. That worker only makes outbound connections to Agentverse.

Worker, on the ARTEX host:

```bash
export OFFSEC_SEED="choose-a-long-random-seed"
export LEAD_AGENT_ADDRESS="agent1q..."
export ARTEX_URL="http://127.0.0.1:8787"
export ARTEX_USER="..."
export ARTEX_PASSWORD="..."
PYTHONPATH=. python3 -m bluedesk.offsec_worker
```

Set `ARTEX_TOKEN` instead of `ARTEX_USER` and `ARTEX_PASSWORD` when a bearer token already exists. Optional: `ARTEX_LLM_PROFILE_ID` (default 1), `DEEP_SCAN_REPORT_MINUTES` (default 20), `OFFSEC_PORT` (default 8092). The worker sends a start notice, then a findings summary, into the chat. Deep scan hosts are `kyuto.apurvashelar.me` and `kyuto-prod.onrender.com`. `scanme.nmap.org` stays on the free connectivity check. The process prints its agent address. Put that address in Lead's `OFFSEC_WORKER_ADDRESS`.

Buyer, after funding the wallet from the faucet:

```bash
export BUYER_SEED="choose-a-long-random-seed"
PYTHONPATH=. python3 scripts/pay_deep_scan.py --print-wallet
export LEAD_ADDRESS="agent1q..."
PYTHONPATH=. python3 scripts/pay_deep_scan.py
```

`LEAD_ADDRESS` is the Lead agent address, not the wallet. `BUYER_PORT` defaults to 8093. The client sends `deep scan kyuto.apurvashelar.me I am authorized to test this target`.

What was adapted from the Fetch examples and the market notes is in [docs/SKILLS.md](docs/SKILLS.md). The earlier build plan is in [docs/PLAN_FINAL.md](docs/PLAN_FINAL.md).
