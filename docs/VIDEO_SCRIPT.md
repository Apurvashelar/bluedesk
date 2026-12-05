# BlueDesk demo video script

Length: about 4 minutes 10 seconds. Slides are in [demo/index.html](../demo/index.html). Commands and prompts are in [demo/runbook.html](../demo/runbook.html).

Cut all waiting time in the edit.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Slide 1, title | This is BlueDesk, an on-demand AI security team on Fetch.ai. |
| 0:07 | Slide 2, problem | Small companies face the same attacks as large ones, without a security team. |
| 0:17 | Slide 3, specialists | Lead takes each request. Vuln checks repositories, Phish checks email, and Threat Intel checks indicators. OffSec tests live sites, Patch opens fixes, and Review checks those fixes. |
| 0:37 | Slide 4, Tribunal | On email, repository and code review verdicts, two agents argue and a third judges. Known malware can never be argued down. |
| 0:49 | Slide 5, fake job offers | North Korean campaigns send developers job repositories that run malware. |
| 0:59 | ASI:One, send the LinkedIn prompt, show the reply | A developer asks before cloning one. BlueDesk returns malicious, 100 out of 100. A VS Code task runs on folder open, and the server executes remote code. Vuln never cloned or ran it. |
| 1:21 | ASI:One, send the finance email prompt, show the reply | A reported password email gets the same treatment. Phish marks it malicious and lists the reasons. |
| 1:33 | Slide 6, chalk and debug | In September 2025, attackers published bad versions of chalk and debug. Our demo app pins both. |
| 1:41 | ASI:One, send the full audit prompt, show the report | One sentence runs a full audit. Vuln finds the bad versions, Threat Intel confirms them, and OffSec grades the live site. Patch opens a pull request and Review checks it. |
| 2:05 | Send `details review` | Each agent can show its work, including the judge's ruling. |
| 2:15 | GitHub, open the new pull request | This pull request is new. It pins both packages to clean releases, links the advisories and lists the cleanup steps. Review has posted its verdict. |
| 2:33 | Slide 7, FBI alert | ARTEX is an AI penetration testing framework. In November, the FBI warned that some intrusions using it reached privileged access in under three hours. |
| 2:47 | Slide 8, public reporting | Its creator withdrew it in October. Copies are still in use. |
| 2:53 | Slide 9, capabilities | ARTEX takes a goal in plain language. Its agents plan and run the tests. |
| 3:03 | Slide 10, controls | BlueDesk requires payment, a consent statement, an allowlisted host and a target approval. |
| 3:15 | ASI:One, send the deep scan prompt, show the invoice | Lead sends an invoice for 0.1 test FET. |
| 3:21 | Terminal, run the buyer, then `verify_payment.py` | Our buyer agent pays on the Fetch testnet. This command reads the ledger and confirms the payment. |
| 3:33 | Terminal, worker log | The worker on our machine receives the request, starts ARTEX and approves only our host. |
| 3:43 | Terminal, run `artex_task.py 5` | This is our run from this morning. ARTEX planned its tests, then paused for a human. It recorded no findings. |
| 3:55 | Slide 11, Fetch.ai | The agents are on Agentverse and use the Chat Protocol and the Payment Protocol. |
| 4:04 | Slide 12, close | BlueDesk gives a small team security help in one chat. Thank you. |

## Before recording

- Follow the setup section of the runbook.
- Do not run the full audit before the take, so the pull request is new on camera.
- Read counts and grades from the screen.
