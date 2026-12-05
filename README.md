# README front (draft)

Do not paste this on top of the existing README header. The repo already starts with the title, the innovationlab and hackathon badges, the Lead Agent address, the Agentverse profile, and the hosted endpoint (commits dbf7fcc, fc9adc5). Leave that header as it is. The blocks below are what to add or replace after it. The run and secrets sections already in the README belong to the build and stay there.

## One-line pitch

A security team you talk to in one chat. It flags a compromised npm pin, re-checks it, and opens the fix pull request.

Built at the SJSU Fetch-a-thon 2026. Track: Best Use of Fetch.ai.

Demo video: [VIDEO URL]

[Try it in ASI:One](https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5)

Judge tip: type in the message box, not the To: search. Replies can take 1 to 2 minutes or need a reload. The phishing verdict may show in ASI:One's task details panel instead of the chat bubble.

Already in the README header, for reference, not to paste again:

- Address: `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`
- Profile: https://agentverse.ai/agents/details/agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3/profile
- Hosted endpoint: https://bluedesk-lead.onrender.com/submit (Render free tier)

## Agents

| Agent | Role | Address |
|---|---|---|
| Lead Agent | The registered uAgents agent you chat with. Routes each request. Hosted on Render and listed on Agentverse. | `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3` |
| Vuln Agent | Flags known-malicious npm versions and malicious folder-open tasks. | In process, no separate address |
| Review Agent | Re-checks the pinned package.json before merge. | In process, no separate address |
| Patch Agent | Opens the pull request that pins the safe version. | In process, no separate address |
| Phish Agent | Gives a verdict on a link or an email. | In process, no separate address |
| OffSec Agent | Connectivity check on allowlisted hosts after consent. Paid ARTEX deep scan is coming. | In process, no separate address |

Agentverse profile README drafts for forge to commit are in `/workspace/stage/agentverse/`.

## Demos

1. **Sept 2025 npm compromise.** A real Express 5.3.0 fork pins debug@4.4.2 (GHSA-4x49-vf9v-38px, MAL-2025-46974). Say `check express`, then `yes`. Vuln Agent flags it, Review Agent re-checks, Patch Agent opens a pull request that pins debug to 4.4.1. [VERIFY]
2. **Phishing email.** Say `check email`. Phish Agent returns a verdict for a spoofed verification email. Gauntlet passed this in ASI:One. The verdict may appear in the task details panel, not the chat bubble.
3. **Fake job-test repo.** Say `scan repo`. Vuln Agent flags a .vscode/tasks.json that runs on folder open and hides a base64 URL. It reads the file and never runs it. Gauntlet passed this in ASI:One.

## Architecture

```mermaid
flowchart LR
    U[User] --> A[ASI:One chat]
    A -->|Agent Chat Protocol| AV[Agentverse proxy]
    AV --> L[Lead Agent, hosted on Render]
    L --> V[Vuln Agent]
    L --> R[Review Agent]
    L --> P[Patch Agent]
    L --> H[Phish Agent]
    L --> O[OffSec Agent, free TCP 80 and 443]
    V --> OSV[Advisory table: OSV and GHSA ids]
    P --> GH[GitHub pull request on the Express fork]
    H --> IOC[Local IOC set, VirusTotal and urlscan.io when keyed]
    O --> T[Allowlisted hosts]
    L -.->|coming: Payment Protocol, then OffSec worker| FET[Dorado testnet FET]
    FET -.->|coming, not verified| X[ARTEX autonomous pentest]
```

Vuln, Review, Patch, Phish and OffSec run in the Lead Agent process. The ARTEX deep-scan path is coming and [VERIFY].

## Authorized testing only

OffSec Agent refuses unless the message contains `I am authorized to test this target`. The free `scan` command connects only to scanme.nmap.org, kyuto-prod.onrender.com and kyuto.apurvashelar.me, opens ports 80 and 443 only, sends no exploit payloads, and allows at most 3 checks per minute. A paid `deep scan` through ARTEX is being built and is not available yet. The allowlist still applies.

## Quickstart

The README already has the venv, install, test, and run steps. Leave those in place. A clean-clone setup passed at commit 86f68c5, and gauntlet later reported 29 tests passing at bfdaea9. [VERIFY that a clean clone of current main still follows the same steps]
## Run the pin check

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

Set `ARTEX_TOKEN` instead of `ARTEX_USER` and `ARTEX_PASSWORD` when a bearer token already exists. Optional: `ARTEX_LLM_PROFILE_ID` (default 1), `ARTEX_MAX_WAIT` (default 1500), `OFFSEC_PORT` (default 8092). The process prints its agent address. Put that address in Lead's `OFFSEC_WORKER_ADDRESS`.

Buyer, after funding the wallet from the faucet:

```bash
export BUYER_SEED="choose-a-long-random-seed"
PYTHONPATH=. python3 scripts/pay_deep_scan.py --print-wallet
export LEAD_ADDRESS="agent1q..."
PYTHONPATH=. python3 scripts/pay_deep_scan.py
```

`LEAD_ADDRESS` is the Lead agent address, not the wallet. `BUYER_PORT` defaults to 8093. The client sends `deep scan kyuto.apurvashelar.me I am authorized to test this target`.

What was adapted from the Fetch examples and the market notes is in [docs/SKILLS.md](docs/SKILLS.md). The earlier build plan is in [docs/PLAN_FINAL.md](docs/PLAN_FINAL.md).
