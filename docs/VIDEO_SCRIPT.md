# BlueDesk demo video script

Target length: about 3 minutes 55 seconds. Deck is `demo/index.html` (open it in a browser, press `f` for full screen, arrow keys or space to advance). Every ASI:One prompt starts with `@bluedesk-lead`.

## Part 1: deck (0:00 to 1:08)

| Time | On screen | Presenter says |
|---|---|---|
| 0:00 | Slide 1, title with the seven avatars | This is BlueDesk, an on-demand AI security team. Seven Fetch.ai agents, one chat in ASI:One, and you pay per task. |
| 0:08 | Slide 2, the three attacks and the crossed-out SOC, email vendor and pentest retainer | Small companies get the same attacks as banks: hijacked npm packages, fake job-interview repos from North Korea, phishing aimed at finance. They have no SOC, no email vendor and no pentest retainer. |
| 0:20 | Slide 3, the team | So we built the team. Lead runs it, and six specialists each do one job. |
| 0:26 | Slide 4, the Tribunal flow | Two things make it enterprise ready. First, the Tribunal. On Phish, Vuln and Review verdicts, two sub-agents argue and a Judge rules. Code limits any change to one level, and known-bad evidence can never be argued down. |
| 0:40 | Slide 5, ARTEX | Second, ARTEX. Attackers abused this framework so heavily that its creator pulled it, and the FBI warned about it in November. We give defenders the same engine, behind payment, consent, an allowlist and ARTEX's own target gate. |
| 0:56 | Slide 6, Fetch.ai stack | It all runs on Fetch.ai: a uAgents Bureau, seven Agentverse profiles, the Chat Protocol and the Payment Protocol. |
| 1:03 | Slide 7, architecture | Here's how it fits together. |
| 1:06 | Slide 8, live demo | Let's see it live. |

## Part 2: live demo in ASI:One (1:08 to 2:56)

### Scene A: a developer gets targeted (1:08 to 1:50)

| Time | On screen | Presenter says |
|---|---|---|
| 1:08 | ASI:One chat. Type: `@bluedesk-lead I received this repo from someone on LinkedIn, they are willing to pay me to fix the issues. Can I clone and review: https://github.com/paalgyula/react-fe-exam` | A developer gets a LinkedIn offer: fix the bugs in this repo and get paid. Before cloning it, they ask BlueDesk. |
| 1:17 | Reply arrives in about 5 seconds: MALICIOUS 100/100. Scroll slowly past the hidden `folderOpen` task, the jsonkeeper.com stager, `server/controllers/reportController.js:169` with `new Function`, the Contagious Interview guidance and "Tribunal upheld, 100%". | Five seconds. Malicious, 100 out of 100. Vuln never cloned or ran it. A hidden VS Code task fires when the folder opens and pulls a stager from jsonkeeper.com. It's North Korea's Contagious Interview playbook, and the Tribunal upheld it. |
| 1:33 | Type: `@bluedesk-lead My teammate already opened that repo in VS Code yesterday. The task fetched https://www.jsonkeeper.com/b/QJZCG. Enrich that indicator and tell me what to do.` | But a teammate already opened it. |
| 1:38 | Threat Intel reply: MALICIOUS 85/100, VirusTotal 10/91, 3 OTX pulses, block at DNS, proxy and mail gateway. | Threat Intel checks the stager: malicious, ten VirusTotal engines, three OTX pulses. Then it says what to do: block it at DNS, the proxy and the mail gateway. |

### Scene B: the whole team on one repo (1:50 to 2:36)

| Time | On screen | Presenter says |
|---|---|---|
| 1:50 | Type: `@bluedesk-lead Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target` | Now the whole team, from one sentence. |
| 1:55 | One report arrives after about 20 seconds: the "high risk" headline, one line per agent (Vuln, Threat Intel, OffSec grade D, Patch, Review), the numbered "Do this now" list and the Judge's ruling. Scroll slowly. | One report. Vuln finds the hijacked chalk and debug versions. Threat Intel confirms them. OffSec grades the live site a D. Patch opens the fix, Review runs 46 security checks on it, and three sub-agents debate the verdicts. Then it tells you exactly what to do. |
| 2:20 | Click "open pull request 1". GitHub PR page: version pins, advisory links, aftercare checklist, Review's comment. | And here's the fix on GitHub. About twenty seconds, start to finish. |

### Scene C: the finance team's phishing email (2:36 to 2:56)

| Time | On screen | Presenter says |
|---|---|---|
| 2:36 | Type: `@bluedesk-lead Investigate the 'password expires today' email our finance team reported as suspicious` | Finance forwards a "password expires today" email. |
| 2:41 | Phish reply: MALICIOUS 100/100 with its reasons. | Malicious, 100 out of 100, with the reasons spelled out. The deep investigation with live threat intel costs half a cent, 0.005 FET, on the Payment Protocol. |

## Part 3: paid ARTEX pentest (2:56 to 3:40)

| Time | On screen | Presenter says |
|---|---|---|
| 2:56 | ASI:One: send `@bluedesk-lead deep scan kyuto-prod.onrender.com I am authorized to test this target`; show the payment invoice reply. Then the buyer terminal: run `PYTHONPATH=. .venv/bin/python scripts/pay_service.py --message "deep scan kyuto-prod.onrender.com I am authorized to test this target"`. Show `RequestPayment ... 0.1 FET`, `CommitPayment: <tx hash>`, then the dispatch message. | Now a paid pentest. Lead sends an invoice for 0.1 FET. Our buyer agent pays on the Dorado testnet, and Lead checks the transaction on the ledger before dispatching anything. |
| 3:09 | Worker terminal. Highlight `DeepScanRequest received from ... host ...`, `ARTEX task created ...`, and `ARTEX target gate for task ...` approving our host and denying the others. In the buyer terminal, the `ChatMessage: OffSec Agent: ARTEX task <id> started on <host>. Findings will follow.` line. | On our machine, the OffSec worker gets a typed DeepScanRequest through its mailbox, with no open port. It starts an ARTEX task, and the target gate approves our host and nothing else. |
| 3:21 | Browser, ARTEX dashboard at `localhost:8787`: the task, its planned tests, ASI:One as the model. | Here's the task in ARTEX, with the tests it planned and ASI:One as its model. |
| 3:28 | **Edit cut.** Buyer terminal: `ChatMessage: OffSec Agent: ARTEX task <id> ... status ...`, then `final message received`. | The summary comes back. To be straight: a full run needs a funded, stronger model. In our demo window, ARTEX planned its tests and reported no findings. |

## Part 4: close (3:40 to 3:55)

| Time | On screen | Presenter says |
|---|---|---|
| 3:40 | Slide 9, what's next and links | BlueDesk is a security team for companies that can't hire one. You pay for the one email or the one pentest you need today. The code and Lead's Agentverse profile are linked below. Thanks. |

## Recording checklist

- Two minutes before recording, send Lead one message in ASI:One (for example `pricing`) so the Render service is awake.
- Start ARTEX and check that the dashboard loads at `http://localhost:8787`.
- Start the OffSec worker in its own terminal with the same `OFFSEC_SEED` as the registered worker (otherwise its address won't match Lead's `OFFSEC_WORKER_ADDRESS`, Lead reports the worker offline and never asks for payment). Also set `LEAD_AGENT_ADDRESS`, `ARTEX_URL=http://127.0.0.1:8787`, `ARTEX_USER`, `ARTEX_PASSWORD`, and `DEEP_SCAN_REPORT_MINUTES=3` so the summary arrives within the take. Then run `PYTHONPATH=. python3 -m bluedesk.offsec_worker` and wait for its address to print.
- In the buyer terminal, set `BUYER_SEED` and `LEAD_ADDRESS`, and make sure the buyer wallet has Dorado testnet FET (`PYTHONPATH=. python3 scripts/pay_service.py --print-wallet` shows the address to fund).
- Open tabs in this order: the deck (`demo/index.html`, full screen), ASI:One with a fresh chat, the kyuto-prod pull requests page on GitHub, the ARTEX dashboard. Put the buyer and worker terminals side by side.
- Check the kyuto-prod pull requests before recording. A fresh full audit may open a new pull request or reuse PR #1, so click whichever link Patch posts.
- If a reply is slow in ASI:One, check the task details panel or reload once. Cut the wait in editing.
- Do not push to main while recording. A push can redeploy Render and drop the agents mid-take.
- Turn off notifications and close tabs that show keys or wallet seeds.
