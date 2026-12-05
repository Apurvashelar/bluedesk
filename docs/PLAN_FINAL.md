# BlueDesk final plan

Decided about 12:20 AM PT, Saturday Dec 5, 2026. Demo path frozen at 8:00 AM PT. Submit by 9:30. Official cutoff 10:00. This file is the execution plan. `docs/PLAN_REVIEW.md` is the research behind it: OSV results, payment-protocol traps, hackathon rules. Where they disagree, this file wins.

The ASI:One wallet on the build box has 0.00 FET and is not linked. Payment is not in the demo path until that changes.

## Verdict

One Cursor session can build all five agents by 8:00 AM only if they are five thin wrappers around one module of pure functions, and only if the pull request works in-process before any of those wrappers exist. Five mailbox registrations, a payment, an email inbox, and a site to attack will not all land. Agents 4 and 5 are additive. The demo is green with Lead calling the functions directly.

The separate environment bot builds one fixture repo and a reset script. It does not build a website, a scanner, or any agent.

## A. Five agents in one session

Yes, with a staged cut. No, if the session designs five protocols before a pull request exists.

The code shape that makes five agents the same code as three:

```text
bluedesk/logic.py          pure functions, no uAgents imports
  classify_packages(package_json) -> list[Pin]
  rereview(package_json) -> ReviewVerdict
  check_links(text) -> UrlVerdict
bluedesk/github_pr.py      open/update/comment/reset, GitHub REST only
bluedesk/lead.py           chat protocol, calls logic or sends messages
bluedesk/supply.py         message wrapper around classify_packages
bluedesk/threat_intel.py   message wrapper around check_links
bluedesk/patch.py          message wrapper around github_pr
bluedesk/review.py         message wrapper around rereview
```

`DEMO_INPROCESS=1` makes Lead call `logic.py` and `github_pr.py` and never `ctx.send` to a worker. That flag is the demo if process wiring is red. The functions do not change.

What "five agents" means tonight:

| Agent | Process | What it is allowed to decide |
| --- | --- | --- |
| Lead | the ASI:One agent | Parse a GitHub URL or a link, ask for `yes`, send the final trace. |
| Supply | worker, stage 2 | Call `classify_packages`. Malware pins backward. A plain GHSA with no `MAL-` id bumps to `fixed`. |
| Threat intel | worker, stage 3 | Call `check_links`. No HTTP GET of the user's URL. |
| Patch | worker, stage 2 | Apply the pin list it was sent. It does not choose versions. |
| Review | worker, stage 4 | Call `rereview` on the pull-request branch file. A leftover MAL id is the only thing that forces Patch's second commit. |

Round shape, unchanged from the review and still required: round 1 pins only `chalk@5.6.1` to `5.6.0`. Review re-queries and still sees `debug@4.4.2` (`GHSA-4x49-vf9v-38px`, `MAL-2025-46974`). Round 2 pins debug to `4.4.1`. Both `5.6.2` and `4.4.3` are clean and get named in the pull-request body as the later follow-up, not as the urgent pin. Live OSV numbers are in `PLAN_REVIEW.md` section 3. Re-query the four versions once before the 7:30 dry runs.

Threat intel is not a second opinion on the npm verdict. Supply owns packages. Threat intel owns URLs. Review owns the second OSV query. If a coding agent makes all three call an LLM, stop it.

## B. Hosted vs local, and what the build session should use

### One choice per agent

| Agent | Run it as | Why |
| --- | --- | --- |
| Lead | Local process, `mailbox=True`, `publish_agent_details=True`, chat manifest published | ASI:One needs the chat protocol and a mailbox. You control the seed. Hosted agents ignore `Agent(name, seed, ...)` because the platform already assigned the address. |
| Supply | Local, no mailbox | `requests` to OSV is allowed on hosted too. A hosted worker is a second deploy and a second address to wire. Keep it local until the in-process demo is green. |
| Threat intel | Local, no mailbox | The email poller in section F is a long-running loop. Hosted agents reset globals per invocation. |
| Patch | Local, no mailbox | It holds the GitHub token. Hosted secrets exist and are awkward, and a hosted file that prints the token is a public agent. Token stays in the environment of the machine you control. |
| Review | Local, no mailbox | Same function as Supply's re-query. A hosted copy buys nothing. |

Only Lead is the agent a judge messages. The other four exist so a trace can say "Review sent Patch the remaining ids." Registering five public mailboxes is optional screenshot work after 8:00, not the path.

Hosted is the uptime fallback for Lead alone, after the local demo is green, if the laptop cannot stay awake until the 1:30 PM presentations. `requests` and `cosmpy` are on the hosted allowlist. `Bureau` is not: one agent per hosted project. Do not start that deploy before 8:00 unless local Lead cannot stay up.

### Bureau

The owner's recon is right about the source. In `uagents` 0.26.1, `Bureau` lives in `python/src/uagents/agent.py` (tag `v0.26.1`, commit `47dccab`). `Bureau.run_async` starts `agent.mailbox_client.run()` for every agent whose endpoints are mailbox endpoints, and it does not overwrite those endpoints. Agents that are not mailbox agents get a warning and their endpoints replaced with the Bureau's. The checked-in example `python/tests/examples/44-bureau-chat-agents` runs a Bureau with no `mailbox=True`.

So the source supports one Bureau that holds a mailbox Lead and four local workers. It is untested live. Inspector mailbox connect is still a signed-in browser click per mailbox agent. Plan:

1. Build and demo in-process first.
2. If that is green before 4:30, spend 20 minutes on one Bureau: Lead `mailbox=True`, four workers without mailbox, one process.
3. If ASI:One still reaches Lead and Lead still gets a worker result, keep the Bureau. It is the best ops story for five agents.
4. If it fails, stop. Ship `DEMO_INPROCESS=1`. Do not open a second debugging front.

Separate processes, the shape of [fetch-hackathon-quickstarter](https://github.com/fetchai/innovation-lab-examples/tree/main/fetch-hackathon-quickstarter), are the middle fallback. Five terminals and five mailbox clicks are how the night dies. Do not start there.

`register_chat_agent` and any programmatic register that requires a public endpoint is the wrong tool tonight. Mailbox plus the Inspector "Connect" button is the documented path: [mailbox guide](https://uagents.fetch.ai/docs/agentverse/mailbox), [local uAgent](https://docs.agentverse.ai/v-2/documentation/create-agents/local-agent-u-agent.md).

### What the harness is

The harness is the chat protocol on Lead, one mailbox, and `logic.py`. The quickstarter is a pattern for processes, not a dependency to vendor. fet-example is the payment code, and payment is parked until the wallet has test FET.

Agentverse MCP (`https://mcp.agentverse.ai/sse`, `https://mcp-lite.agentverse.ai/mcp`) creates and manages hosted agents, storage, secrets, and search. It is not a GitHub integration and it does not run a local mailbox process. Use it only for the post-8:00 hosted-Lead fallback. Do not let it be the place the pull request is written.

`npx fetch-skills` is an interactive wizard ([docs](https://innovationlab.fetch.ai/resources/docs/fetch-skills/overview)). A cloud session that cannot press arrow keys will stall. Do not run it. The skills it would install (chat protocol, FET payment) are already specified in `PLAN_REVIEW.md`.

`av-mcp.mdc` is the hosted-agent vibe-coding rule from the Agentverse MCP docs. It pushes the allowlist, hosted layouts, and MCP uploads. Installed as an always-on rule, it will fight this plan and host Patch. Do not install it for this build.

Account-level GitHub, Telegram, and Discord connectors: the public docs index, as of this morning, names tool integrations for Google Calendar and Slack ([changelog](https://docs.agentverse.ai/llms.txt)). It does not document a GitHub connector that opens pull requests. If the signed-in Premium UI can create issues and post comments, that is still not a `package.json` change. Patch uses the GitHub REST API. Do not spend the night proving the connector.

### Paste this to the build session

```text
You are building BlueDesk, a Fetch.ai hackathon agent. Read docs/PLAN_FINAL.md and docs/PLAN_REVIEW.md. PLAN_FINAL wins.

Architect one module before any agent file: bluedesk/logic.py with classify_packages, rereview, and check_links, plus bluedesk/github_pr.py. No uAgents imports in those files. No LLM. No HTTP GET of a user URL. No npm install. chalk@5.6.1 and debug@4.4.2 are unpublished.

Then write Lead only, local, mailbox=True, chat protocol from uagents_core.contrib.protocols.chat, publish_manifest=True. Ack every ChatMessage. Put EndSessionContent only on the final reply. The final text must include the advisory ids and the round trace even if no worker process exists. DEMO_INPROCESS=1 is the default until a worker reply has been seen.

Round 1 of the pull request pins only chalk to 5.6.0. Review (or rereview() if in-process) must still find debug@4.4.2 and that finding is what causes the second commit, to 4.4.1. Allowlist one GitHub repo from the environment. Fine-grained token stays in the environment.

Do not create a fifth network protocol before the in-process pull request has succeeded twice with the reset script. Threat intel and Review are wrappers around check_links and rereview. Add them only after Supply and Patch work, or after the clock hits the cut line in PLAN_FINAL section E, in which case leave them as function calls.

Do not use Agentverse hosted agents, Agentverse MCP, npx fetch-skills, or av-mcp.mdc. Do not put the GitHub token in source. Do not build a website scanner, Juice Shop, or ARTEX. Do not gate the pull request on FET. The ASI:One wallet has 0.00 FET and is not linked.

Copy payment code from fetchai/innovation-lab-examples fet-example only if the owner has funded a Dorado wallet. Seller sends RequestPayment and CompletePayment. Recipient is the fetch1 wallet, not the agent1q address. Ignore the contradictory prose in the generic payment guide.

Pin uagents to the version you actually install and record it. 0.26.1 source can run mailbox agents inside a Bureau. You may try one Bureau for 20 minutes after the in-process demo is green. If it fails, stop and keep DEMO_INPROCESS=1.
```

## C. Offensive demo

Cut it. Do not build the test site. Do not put an offensive agent on ASI:One. Do not record a video of one either.

A local OWASP Juice Shop, shown only on video, still does not help the Best Use of Fetch.ai score. The judges are scoring chat protocol, discovery, and a real action inside ASI:One. A video of a scanner against a demo app shows none of that. It spends the environment bot, and it puts an exploit tool next to a submission that anyone at Fetch can open. ARTEX stays cut for the reasons in `PLAN_REVIEW.md` section 6.

The "zero day / threat intel value" the owner wants is already the npm incident. `chalk@5.6.1` was unpublished and OSV still returns `MAL-2025-46969`. The pull-request body says: pin now, do not bump, rotate secrets from another machine, rebuild browser bundles. That is the threat-intel sentence. It requires no attack.

## D. What the environment bot builds

One GitHub repo. Nothing else.

Name it whatever the owner already owns. Suggested name `demo-shop`. Contents:

- `package.json` only, exact pins, no lockfile, `"private": true`:

```json
{
  "name": "demo-shop",
  "private": true,
  "dependencies": {
    "chalk": "5.6.1",
    "debug": "4.4.2"
  }
}
```

- `README.md` of about ten lines: this is a fixture, npm unpublished these versions, do not run `npm install`, BlueDesk will open a pull request that pins chalk to 5.6.0 and debug to 4.4.1.
- `scripts/reset.sh`: restore that `package.json` on the default branch, close open pull requests whose head branch is `bluedesk/pin`, delete that branch. Idempotent. Safe to run twice.
- `HANDOFF.md`: owner/repo, default branch, the reset command, and the env var names `GITHUB_TOKEN`, `GITHUB_REPO`. No token value in the file.

The environment bot does not write Python agents, a Bureau, a website, Juice Shop, a scanner, a GitHub Action, or a lockfile. It does not call OSV. It does not open the demo pull request. That is the agent session, so the demo is the agent's action.

The agent session does not commit to `demo-shop` by hand. Patch does, through the API, during a run. Reset puts the fixture back. If both sessions edit `package.json` at the same time, the demo is lying. The handoff file is the only shared contract.

Link-check fixtures live in the agent repo (`bluedesk/fixtures/links.json`), not in `demo-shop`. Two URLs, already chosen: `https://testsafebrowsing.appspot.com/s/phishing.html` and `https://example.com`. Each fixture has two evidence lines and a label `cached`.

## E. Clock

Assume the build session starts at 12:30 AM PT. Drop from the bottom when a row slips. Do not invent a parallel workstream inside the agent session.

| PT | Agent session | Environment bot | Done means |
| --- | --- | --- | --- |
| 12:30–1:15 | `logic.py` against a local `package.json`. Print the two pins. No agents. | Create `demo-shop`, README, `reset.sh`, `HANDOFF.md`. | Pins are chalk `5.6.0`, debug `4.4.1`. Reset script checked in. |
| 1:15–2:00 | Lead mailbox, chat protocol, ASI:One replies `pong` with `EndSessionContent`. | Stop. Do not keep editing the repo. | A fresh ASI:One chat shows `pong`. Address written in the agent README. |
| 2:00–3:30 | `DEMO_INPROCESS=1`. Lead reads the allowlisted repo, opens the two-commit pull request, comments both ids, final chat message has the trace. | Idle unless reset is broken. | Two resets, two successful chats. |
| 3:30–4:30 | Split Supply and Patch. 20 minutes of Bureau, then either keep it or return to in-process. | Idle. | A chat still produces the pull request. If not, in-process stays. |
| 4:30–5:15 | Threat intel wrapper around `check_links`, plus the two fixtures. | Idle. | Both scripted link lines pass. |
| 5:15–6:00 | Review wrapper around `rereview`, only if Supply and Patch are actually messaging. | Idle. | The second commit happens because Review said debug was still present. Otherwise `rereview()` stays in-process. The demo still counts. |
| 6:00–6:45 | Dry run of the full script once. Fix only blockers. | Idle. | One green run. |
| 6:45–7:30 | Email inbox, section F, only if link check is green and the owner has handed over an app password or a live AgentMail inbox. | Idle. | One email in, one verdict email out. If the credential is missing, skip. |
| 7:30–8:00 | Three fresh ASI:One chats. Reset between them. | Idle. | Three greens. Freeze. |
| 8:00–9:00 | Profile README, shared chat URL, two-minute video, public agent repo. | Idle. | A judge who was not there can repeat the script. |
| 9:00–9:30 | Submit the way the Sphere says. | Idle. | Submitted. Lead still running. |

### Cut lines

| Clock | If this is not true | Do |
| --- | --- | --- |
| 1:15 | `logic.py` does not print the two pins | Stay on logic. Lead can slip to 2:00. Do not start workers. |
| 3:30 | No pull request has opened | Stay `DEMO_INPROCESS=1` for the rest of the night. Skip Bureau, skip Review-as-a-process. |
| 4:30 | Bureau or split processes are red | Stop. In-process is the demo. |
| 5:15 | Link fixtures fail | Fix fixtures. Do not start email. |
| 6:00 | Review-as-a-process is not messaging | Call `rereview()` inside Lead. Do not debug a fifth process. |
| 6:45 | No app password and no AgentMail inbox | Email is a slide. |
| Any time | Wallet still 0.00 FET or unlinked | Payment stays cut. |
| Any time | Someone starts a website or a scanner | Stop that work. |

Priority if you have to throw the schedule away: Lead replies, the two OSV verdicts, one real pull request with both pins and the incident paragraph, then the second round, then the two link lines, then email, then payment. Workers are last among things that matter.

### From the owner, and when

| Need | When it blocks | If it is missing |
| --- | --- | --- |
| In-person check-in for every teammate | Prize eligibility, already | A working agent does not fix it. |
| GitHub repo name plus a fine-grained PAT, one repo, Contents and Pull requests only | 2:00 AM, the pull-request block | The agent session cannot open the demo. |
| The machine running Lead stays awake, on power, through about 4:00 PM | After 8:00 | Hosted Lead fallback, and only then. |
| Dorado wallet linked and holding test FET | Payment, which is optional | Leave payment out. Do not debug FET. |
| A dedicated Gmail app password, or an AgentMail inbox that already receives mail | 6:45 AM, email stretch | Email is a slide. |
| Sphere submission checklist | 8:00–9:00 | Follow the Sphere over this file if they disagree. |

## F. Report-phishing inbox

This is a real product line and a stretch for tonight. It is not the uAgents mailbox. Employees forward a suspicious message to something like `report@...`. Threat intel reads the mail, runs `check_links` on the extracted URLs and the sender domain, and replies by email with safe, suspicious, or malicious plus the evidence lines. The same function serves ASI:One. An email verdict does not need an ASI:One session, and tonight it should not try to open one. If you want the judge to see it in chat, paste the reply during the video. Do not build a bridge.

Who it undercuts is in section G. The implementation choice is separate from the pitch.

| Option | Tonight | Why |
| --- | --- | --- |
| Dedicated Gmail, IMAP poll, SMTP reply, app password | The one to try. About 1 to 1.5 hours once the app password exists. | No domain, no MX, no Cloud project. `imaplib` polls every 20 seconds. `smtplib` replies to the forwarder. Google must actually issue the app password. If the account cannot create one, stop. Do not start the OAuth consent-screen path. |
| AgentMail | 15-minute probe, then stop. | Built as an agent inbox with webhooks and a Python SDK. Their blog lists a free tier of 3 inboxes ([comparison](https://www.agentmail.to/blog/agentmail-vs-mailgun)); a Nov 24, 2026 roundup says 3 inboxes and 3,000 emails/month ([roundup](https://zeroraised.com/blog/best-inbound-email-api-for-indie-developers)). Confirm the live number at [pricing](https://www.agentmail.to/pricing). A webhook needs a public URL this box does not have, so poll their API. If the inbox is not receiving within 15 minutes, drop it. |
| Cloudflare Email Routing plus an Email Worker | Not tonight unless a domain is already on Cloudflare DNS. | Inbound routing is unlimited on the free plan ([pricing](https://developers.cloudflare.com/email-service/platform/pricing/)). Sending the reply to an arbitrary employee is Email Sending. On Workers Free that only goes to verified destinations. The reply is the feature, so the free plan does not finish the job. |
| Mailgun or SendGrid inbound parse | Not tonight. | Mailgun's free plan includes one inbound route and 100 emails/day ([pricing](https://www.mailgun.com/pricing/)), and it still needs a verified domain and MX. Account and DNS delays miss 8:00. |
| Gmail API with a Google Cloud OAuth client | Not tonight. | It is the right long-term client. The consent screen and an unverified app are how this slips past 8:00. |

Hook, when the credential exists: a loop inside the Threat intel process calls `check_links`. Lead's chat handler calls the same function. No second verdict table. The email body is plain text: verdict, two evidence lines, and "this is not a mail gateway; it checked the URLs in what you forwarded." Ignore attachments. Cap one reply per message. Do not fetch the URLs.

Cut line: 6:45 AM, and only after the ASI:One link lines are green. Effort after that is 1 to 1.5 hours. If it slips, the pitch slide still uses it. The live demo does not.

## G. Who would hire this

pstack's arena, sharpen, and reframe skills are installed in this environment. Arena would spawn competing drafts and miss the build window, so it was not run. Sharpen and reframe were applied directly. The deeper question is not "what else can the agents do." It is "which bill does a buyer already pay, and which artifact in the demo is the thing they would hire." The raw material is the price pages and the chalk incident, not a feature brainstorm. The check that the ranking is right: a judge can name the buyer and the price without seeing the code.

The owner's description can be three different products. The sign that splits them:

| Product | The word for it | How you know that's the one |
| --- | --- | --- |
| Pin a known-malicious release and prove the pin | Known-malicious response, not generic SCA | The advisory id starts with `MAL-`. A normal CVE wants a bump. This wants a pin and a secret-rotation checklist. |
| An employee forwards one message and gets a verdict | User-reported phishing triage | There is no MX change and no per-seat agent. One shared address. |
| Attack a site the user names | Offensive testing | The user supplies a target. That product is cut. |

The hackathon product is the first. The email inbox is the second, and it is the slide. The third is not a feature.

Rank is `0.3 * hireability + 0.7 * demoable tonight`, each scored 1 to 5. Hireability is how clearly a buyer and a price exist. Demoable is what this team can show by 8:00 AM. A perfect buyer you cannot show loses to the pull request.

| # | Buyer | Incumbent and price | What BlueDesk does | Agents | Tonight | Hire | Demo | Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Startup or OSS maintainer with no GitHub Code Security and no Copilot coding agent | GitHub Code Security is $30 per active committer per month. Secret Protection is $19. Assigning a Dependabot alert to a coding agent needs Code Security plus that Copilot plan. [GitHub](https://github.com/security/advanced-security), [Apr 7 2026 changelog](https://github.blog/changelog/2026-04-07-dependabot-alerts-are-now-assignable-to-ai-agents-for-remediation/), [unbundling note](https://github.com/resources/insights/evolving-github-advanced-security) | Reads `package.json`, separates `MAL-` from a normal GHSA, opens the pin pull request | Lead, Supply, Patch, Review | The live demo | 5 | 5 | 5.0 |
| 2 | The same buyer, the morning a package is compromised | A bump bot will ship the bad version. GitGuardian recorded Dependabot and Renovate merging malicious axios within the hour. [Writeup](https://blog.gitguardian.com/renovate-dependabot-the-new-malware-delivery-system/) | Pull-request body is the playbook: pin, do not bump, rotate secrets from another machine, rebuild bundles, advisory ids | Patch writes the body Review requires | Same pull request, no extra build | 5 | 5 | 5.0 |
| 3 | Startup collecting SOC 2 evidence for one library incident | The evidence today is a screenshot of a Dependabot alert they may not have | The pull-request comment is the evidence: package, bad version, id, pin, timestamp | Review's comment | Add the paragraph to the comment. No new agent | 4 | 4 | 4.0 |
| 4 | Maintainer who wants `main` to reject a known-malicious pin | `osv-scanner` in CI already does the check. [Repo](https://github.com/google/osv-scanner) | A workflow that fails on `MAL-` for these two versions | None. It is the same OSV call | Video, unless the env bot has spare time after handoff. Do not block the agents | 3 | 3 | 3.0 |
| 5 | 20-person company whose "security team" is the founder | Material Security Essentials is $4 per user per month, billed annually, and the page lists an automated agent for user-reported phishing. [Pricing](https://material.security/pricing). Defender for Office 365 Plan 1 is $2 per user per month annually. [Guideflow, citing Microsoft](https://www.guideflow.com/blog/intelligent-email-protection-software). Proofpoint Essentials Business is about $2.75 per active user per month on an Oct 2021 US MSRP sheet, [PDF](https://www.proofpoint.com/sites/default/files/data-sheets/pfpt-uk-ds-essentials-pricelist-msrp-us.pdf). Abnormal is quote-only. [G2](https://www.g2.com/compare/abnormal-ai-vs-proofpoint-essentials-for-small-business) | One `report@` address. Forward a message, get a verdict. Not a gateway, not per seat | Threat intel | Stretch after 6:45, else slide | 5 | 2 | 2.9 |
| 6 | Team that pastes links into Slack or Teams | Defender already scans Teams links for Microsoft 365 customers | Same `check_links` behind a webhook | Threat intel | Slide. A Slack app is a new OAuth app | 3 | 2 | 2.3 |
| 7 | MSP with many client repos | Their RMM stack, per client | One Lead, a token per tenant | Lead plus a tenant table | Slide. Multi-tenant tokens are how you leak a credential | 4 | 1 | 1.9 |
| 8 | Maintainer of several repos during a campaign like axios | Opening the pins by hand | Fan-out of the same pull request | Patch | Slide. Tonight is one repo | 4 | 1 | 1.9 |
| 9 | Company that wants a monthly "are we pinned to malware" digest | Dependabot malware alerts, opt-in, npm, Mar 17 2026. [Changelog](https://blog.github.com/changelog/2026-03-17-dependabot-now-detects-malware-in-npm-dependencies/) | A cron and an email | Supply | Roadmap | 4 | 1 | 1.9 |
| 10 | Buyer who wants the secrets actually rotated | The human with a password manager | The agent does not log into anything or rotate keys | None | Do not build | 4 | 1 | 1.9 |
| 11 | Broker or insurer asking for an attachment | A PDF export of the pull request | Slide | None | Slide | 2 | 1 | 1.3 |
| 12 | Someone who wants a site tested | A pentest firm, or ARTEX | Not this product | None | Cut | 1 | 1 | 1.0 |

### What the pitch features

Use 1, 2, and 3 in the live demo. They are one pull request. The sentence on the Agentverse README:

> BlueDesk is the on-call engineer a small team hires when a popular npm package goes malicious. It pins the bad version, opens the pull request, and writes down the advisory ids. GitHub charges $30 per active committer per month for Code Security before a coding agent will do that work.

Use 5 on the slide and in the last twenty seconds of the video. Say "one shared report address, not a per-seat mail gateway." Do not say BlueDesk replaces Proofpoint, Defender, or Material for a company that has already deployed them. Material's own Essentials plan already includes the automated report-phish agent at $4 per mailbox. The buyer is the company that will not turn that on.

4, 6, 7, 8, 9, and 11 are slides if someone asks. 10 and 12 are not in the pitch.

### Words worth keeping

These change what gets built. Each one is tied to a page that uses it that way.

| Term | Meaning | Where it already exists | What to ask the build agent for |
| --- | --- | --- | --- |
| Known-malicious (`MAL-`) | OSV's id for a package release that is malware, distinct from a CVE. | [MAL-2025-46969](https://osv.dev/vulnerability/MAL-2025-46969) | If any id or alias starts with `MAL-`, pin backward. |
| User-reported phishing | An employee forwards one message. The product triages that report. | Material's pricing page calls out an automated agent for user-reported phishing. [Pricing](https://material.security/pricing) | One inbox, one reply, the `check_links` function. |
| Software composition analysis | Matching declared dependency versions to an advisory database. | osv-scanner, Dependabot. | One `querybatch`. Do not install the packages. |
| Emergency pin | The urgent action is an exact older version, not the newest fixed version. | The chalk incident: 5.6.0 and 5.6.2 are both clean, and the urgent action is still the pin. | Round 1 and round 2 write exact versions only. |

Neighboring fields, and where the analogy stops. Mail security (Material, Proofpoint, Defender) already solved "a person reports a message and a product answers." What carries over is the report address and a written verdict. What does not carry over is an MX record, a sandbox, or a per-seat agent. AppSec SCA (Dependabot, osv-scanner, Socket) already solved "this version is bad." What carries over is the OSV query. What does not carry over is lockfile regeneration, every ecosystem, and auto-merge.

The thing the owner has not named: Defender at $2 per user is the real SMB incumbent, and many of those companies already have it inside a Microsoft 365 SKU. BlueDesk's email pitch is only true for the team that has not bought a per-seat product and will not. The npm pitch is true even for a team that has Dependabot, because Dependabot's coding-agent handoff is the $30 SKU they do not have, and a bump is the wrong action on a `MAL-` id.

## Sources added in this pass

- uagents 0.26.1 `Bureau` in `python/src/uagents/agent.py` at tag `v0.26.1`: https://github.com/fetchai/uAgents/releases/tag/v0.26.1
- Fetch-skills wizard: https://innovationlab.fetch.ai/resources/docs/fetch-skills/overview
- Agentverse MCP and `av-mcp.mdc`: https://docs.agentverse.ai/documentation/advanced-usages/agentverse-mcp
- Cloudflare Email Routing pricing: https://developers.cloudflare.com/email-service/platform/pricing/
- Mailgun pricing: https://www.mailgun.com/pricing/
- AgentMail comparison and pricing: https://www.agentmail.to/blog/agentmail-vs-mailgun and https://www.agentmail.to/pricing
- Material Security pricing: https://material.security/pricing
- GitHub Code Security and Secret Protection: https://github.com/security/advanced-security
- Proofpoint Essentials US MSRP sheet (dated 10/21 on the PDF): https://www.proofpoint.com/sites/default/files/data-sheets/pfpt-uk-ds-essentials-pricelist-msrp-us.pdf
- Defender Plan 1 price as cited by Guideflow on Nov 4, 2026: https://www.guideflow.com/blog/intelligent-email-protection-software

OSV, payment, chat protocol, and ARTEX sources stay in `docs/PLAN_REVIEW.md`.
