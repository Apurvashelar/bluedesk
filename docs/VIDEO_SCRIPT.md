# BlueDesk demo video script 🎬

The full cut runs about 5 minutes 20 seconds. The short cut runs about 4 minutes 40 seconds: skip every row marked ✂️. To get near 4 minutes, also skip story C and trim slide 4.

Open [demo/index.html](../demo/index.html) for the slides and [demo/runbook.html](../demo/runbook.html) for setup, commands and fixes. Every ASI:One prompt is in the runbook with a copy button.

Talk the way you would talk to a friend who writes code. Smile on the jokes. Pause after the numbers.

## Intro (0:00 to 1:05)

| Time | On screen | Say |
|---|---|---|
| 0:00 | Slide 1, title | Hi! This is BlueDesk, a security team you can message. It is seven agents in one ASI:One chat, you pay per task, and nobody asks for a standup. |
| 0:10 | Slide 2, the problem | A five person startup gets the same attacks as a bank. The bank has a security team. The startup has whoever is still awake. |
| 0:19 | Slide 3, meet the team | So we built the team. Lead takes your request and six specialists do the work. |
| 0:26 | Slide 4, specialists | Vuln reads a repository without cloning it. Phish runs about 65 checks on a reported email. Threat Intel asks 13 sources. OffSec grades your live site. Patch opens the fix as a pull request, and Review runs 46 security checks on it. Yes, it reads the whole diff. |
| 0:47 | Slide 5, Tribunal | We also do not trust a first opinion. On email, repository and code review verdicts, one sub agent argues for the verdict and another argues against it. Then a judge rules in a few seconds. Our code stops them from talking down known malware, however persuasive the attacker's text is. |
| 1:01 | Slide 6, four stories | Here are four real situations. |

## Story A: the LinkedIn gig (1:05 to 1:55)

| Time | On screen | Say |
|---|---|---|
| 1:05 | Slide 7, news clips | Someone on LinkedIn offers you money to fix a few bugs. Microsoft and Atlassian have both written about this. North Korean hackers send a repository, and opening it runs their malware. |
| 1:17 | ASI:One, send the LinkedIn prompt | So before cloning, our developer asks BlueDesk. |
| 1:26 | Reply: MALICIOUS 100/100. Scroll slowly | Malicious, 100 out of 100. Vuln never cloned it. A VS Code task runs when you open the folder, and the server runs whatever a remote host sends back. The report tells you not to open it and what to do if you already did. |
| 1:40 ✂️ | Send the teammate prompt | Naturally, a teammate already opened it. |
| 1:45 ✂️ | Threat Intel reply. Read the counts on screen | Threat Intel checks the address the task calls, shows which sources flag it, and tells us what to block. |

## Story B: one sentence, new pull request (1:55 to 3:00)

| Time | On screen | Say |
|---|---|---|
| 1:55 | Slide 8, chalk and debug | In September 2025 an attacker phished one npm maintainer and published bad versions of chalk and debug. Those packages have over 2 billion downloads a week. Our demo app still uses two of the bad versions. On purpose, I promise. |
| 2:07 | ASI:One, send the full audit prompt | One sentence puts the whole team on it. |
| 2:13 | One report arrives. Scroll past the headline, the agent lines and "Do this now" | One report. Vuln found the bad versions and Threat Intel confirmed them. OffSec graded the live site. Patch opened a pull request, Review checked it, and the Tribunal gave a second opinion. The to-do list at the bottom is numbered, so Monday morning is planned. |
| 2:30 | Send `details patch`, then `details review` | Any agent will show its work. Patch shows the versions it picked. Review shows its checks, and the judge explains the ruling. |
| 2:41 | Click the pull request link. Scroll the table, the checklist and Review's comment | This pull request did not exist two minutes ago. It rolls both packages back to a clean release and links the advisories. It lists the cleanup steps, including which secrets to rotate. Review posted its verdict underneath. |
| 2:55 ✂️ | Terminal, `gh pr list` with the creation time | GitHub agrees about the timestamp. |

## Story C: the password email (3:00 to 3:18)

| Time | On screen | Say |
|---|---|---|
| 3:00 | ASI:One, send the finance email prompt | Finance reports an email that says "your password expires today". |
| 3:07 | Phish reply with reasons | It is malicious, and Phish shows why. A deeper investigation costs 0.005 test FET, about half a cent. |

## Story D: the serious one, and the receipts (3:18 to 5:00)

Drop the jokes for the first two rows.

| Time | On screen | Say |
|---|---|---|
| 3:18 | Slide 9, FBI alert | This is ARTEX, an AI penetration testing framework. In November the FBI published an alert about it. Some intrusions reached privileged access in under three hours. In attacks on South Korean financial firms, the data of about 67,000 people was taken. |
| 3:32 ✂️ | Slide 10, headlines | Its creator took the code down in October. Copies are still around. Microsoft, Google, Amazon and Cloudflare have all published reports. |
| 3:40 | Slide 11, what ARTEX does | You give ARTEX a goal in plain words. Its agents plan tests, run them in a sandbox and share what they learn. This text comes from our own paid run this morning. |
| 3:50 | Slide 12, four locks | We offer it to defenders behind four checks. You pay first. You state that you are authorized. The host must be on our allowlist. ARTEX also asks before it touches a target. |
| 4:01 ✂️ | Slide 13, attacker behavior and our agents | The reports describe attackers hunting for secrets, bad packages and exposed servers. Our agents look for those first. |
| 4:08 | ASI:One, send the deep scan prompt and show the invoice | Here is a paid order. Lead sends an invoice for 0.1 test FET. |
| 4:15 | Right terminal, run the buyer. Show RequestPayment, CommitPayment, CompletePayment | Our buyer agent pays on the Fetch testnet, and Lead checks the ledger before it does any work. |
| 4:25 | New tab, run `verify_payment.py` | You do not have to take our word for it. This asks the ledger. Payment succeeded, with the block number, both wallets and the amount. |
| 4:34 | Left terminal, worker log | The worker on our own machine gets a typed request through its mailbox. It starts an ARTEX task, and the target gate allows our host. |
| 4:43 | Run `artex_task.py 5`, then show the dashboard | Here is this morning's paid run. ARTEX identified the target, planned its tests and then stopped to ask a human. It has zero findings, and we are not going to invent any. |

## Outro (5:00 to 5:20)

| Time | On screen | Say |
|---|---|---|
| 5:00 | Slide 15, Fetch.ai stack | All of this runs on Fetch.ai. The agents are on Agentverse, they talk over the Chat Protocol, and they charge through the Payment Protocol. |
| 5:07 ✂️ | Slide 16, architecture | Lead and five specialists run in the cloud. The pentest worker stays on our own machine. |
| 5:11 | Slide 17, close | BlueDesk is for teams that cannot hire a security team. You pay for the one email or the one pentest you need today. Thanks for watching, and please do not clone that repository. |

## Recording notes

- Run the setup section of the runbook first. The OffSec worker may already be running, so check with `pgrep` before you start one.
- Do not run the full audit before the take. The pull request should appear on camera.
- Cut the waiting in the edit. The buyer's final ARTEX message arrives about 3 minutes after payment.
- Slide 14 holds the payment receipt from this morning. Use it if the live payment fails, and say when it ran.
- Say what is on screen. If a count or grade differs from your memory, read the screen.
