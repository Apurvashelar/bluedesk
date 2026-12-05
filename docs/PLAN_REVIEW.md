# BlueDesk plan review

Reviewed 11:45 PM PT, Friday Dec 4, 2026 (about 07:45 UTC Saturday Dec 5). Submission target is 9:30 AM PT. Official cutoff is 10:00 AM PT. The demo path has to be green by 8:00 AM PT. This file is a build plan. It is not an implementation.

APIs and registry data below were checked against the live docs and live HTTP calls that night. Re-run the four OSV queries in the morning before the dry runs. Advisory data moves.

## 1. Verdict

As written, this is not doable by 8:00 AM. Five mailbox agents, three user-facing flows, a payment wrapped around a fresh urlscan submit, Telegram or Discord, and a scripted review round that tonight's OSV data will not fail, is a system that will still be red at breakfast. The product idea is sound and smaller than it looks. A three-process version that reads one allowlisted `package.json`, classifies `chalk@5.6.1` and `debug@4.4.2` from OSV, opens one real pull request, and corrects that pull request once, can be demoed from ASI:One by 8:00 AM if scope stops moving. Payment is a bonus on every published 2026 Fetch hackpack this review could find, so it is a separate scene, copied from Fetch's own FET example, and it is the first thing to drop if the 12:45 AM spike fails.

The three risks that actually kill the demo:

1. **The review choreography does not match live OSV.** Acceptance check 4 says round 1 ships the lowest fixed version, Review finds a remaining advisory, and round 2 ships the highest fixed version. Queried tonight, `chalk@5.6.0`, `chalk@5.6.2`, `debug@4.4.1`, and `debug@4.4.3` return zero advisories. A "lowest fixed version" of these two packages is already clean. The scripted rejection never fires, so the three-green-runs check fails for a reason that is not a bug in the code.
2. **Payment is specified on the slowest call, and the generic payment guide contradicts itself.** Flow C asks the user to pay, then submits a new urlscan and waits for a screenshot. ASI:One's payment card has to be requested before any slow work. The generic protocol page's prose swaps who sends `CommitPayment` and `CompletePayment`. A coding agent that follows that prose will implement the buyer. The worked FET example does not.
3. **The demo is not replayable, and it has to stay up through the 1:30 PM presentations.** Nothing in the PRD resets `package.json`, closes the bot's pull requests, or deletes the bot branch. Run 2 of "three fresh chats" finds a repo that is already fixed. `chalk@5.6.1` and `debug@4.4.2` are no longer in the npm registry, so any step that tries to `npm install` the demo repo fails. A local mailbox agent that sleeps after 8:00 AM is offline when finalists are announced at noon.

## 2. Rules and requirements fit

### What this event actually published

SJSU Fetch-a-thon 2026 is a 20-hour in-person hackathon, Dec 4–5, at SJSU. The theme is "Build an AI Agent That Gets Hired." The only prize track on the event page is Best Use of Fetch.ai: $750 / $500 / $250. Schedule that matters tonight: submission deadline 10:00 AM PT Saturday, remote; finalists announced 12:00 PM; presentations 1:30 PM; prizes 4:00 PM. Eligibility on the Luma page: students, solo or teams of up to 4, every participant checked in in person, project built during the hackathon. Official chat is an ASI:One Sphere, not this repo. Sources: [Luma](https://luma.com/fetch-mldq), [Fetch event page](https://www.fetch.ai/events/sjsu-fetch-a-thon-2026-lwmhcc0qbwrsaef), [Innovation Lab event page](https://innovationlab.fetch.ai/events/sjsu-fetch-a-thon-2026-lwmhcc0qbwrsaef).

Judges named on the Innovation Lab page are Fetch engineers (Rajashekar Vennavelli, Devam Sheth, Davel Radindra). They will notice a fake review round and a payment implementation that follows the wrong paragraph of their own docs. They will reward an agent they can message at 1:30 PM that does a real thing with their stack.

### The "seven mandatory requirements" are not on the SJSU page

This review found no SJSU hackpack. The event page has prizes, judges, and a pointer to the Sphere. It does not list seven requirements. The PRD makes "meets all seven" a goal and never writes the seven down.

The closest published Fetch hackpacks from 2026 use the same six, and payment is a bonus, not a seventh. Same list on [Fetch-A-Thon 3.0](https://innovationlab.fetch.ai/events/hackathons/fetch-a-thon-3/hackpack), [CalHacks 13.0](https://innovationlab.fetch.ai/events/hackathons/calhacks-13-0/hackpack), [MHacks 2026](https://innovationlab.fetch.ai/events/hackathons/mhacks-2026/hackpack), and [DevGathering 2k26](https://innovationlab.fetch.ai/events/hackathons/dev-gathering-2k26/hackpack):

1. At least one agent registered on Agentverse.
2. Agent Chat Protocol.
3. Discoverable and directly usable in ASI:One.
4. Meaningful tool use or multi-agent orchestration.
5. The primary workflow entirely inside an ASI:One conversation. No custom frontend.
6. A public GitHub repo with run or test instructions.

Bonus items those packs repeat: multi-agent collaboration, the Payment Protocol with a believable price, ASI:One interactive cards, error handling, live data, and an agent that could keep running after the weekend.

Those packs also ask for deliverables the PRD never mentions: a public ASI:One shared-chat URL, an Agentverse profile URL per agent, a short demo video, and a description of the user and the outcome. MHacks additionally says agents must be categorized under Innovation Lab. Fetch-A-Thon 3.0 submissions go through an ASI:One submission agent. SJSU may differ. The Sphere and the 3–4 PM Friday workshop override this section. Read them before 8:00 AM and follow them. Until then, budget half an hour to produce the shared chat, the profile URLs, and a two-minute video, because that is the shape of every sibling event.

### Where the PRD already matches, and where it overshoots

| Fetch bar | PRD | Gap |
| --- | --- | --- |
| One Agentverse agent, chat protocol, ASI:One, no custom UI | Goals 1 and the Fetch.ai features list | Matches. Register the Lead. Workers can stay local. |
| Tool use or orchestration | Five agents and a real PR | The PR is the tool use. Five agents is more orchestration than the rule asks for. |
| Public repo plus run instructions | "in build" | This repo has no agent yet. The README has to grow run steps, the Lead address, and the exact demo lines. |
| Payment | Goal 4, treated as mandatory | Bonus on the sibling packs. Still worth a copied scene. It must not gate the pull request. |
| Interactive cards | Explicit non-goal | Correct for tonight. Cards are a bonus, and the reply format has two shapes (JSON if the user @-mentions you, prose if the planner routed them). That is a bug farm. [Cards docs](https://innovationlab.fetch.ai/resources/docs/interactive-cards/asi-interactive-cards). |
| An agent someone would hire | The product story | This is the actual theme, and it is the best part of the PRD. The hire is the pull request, not the headcount of agents. |

The problem statement checks out, and it is the right wedge.

- Sep 8, 2025: `chalk@5.6.1` is [MAL-2025-46969](https://osv.dev/vulnerability/MAL-2025-46969) (alias GHSA-2v46-p5h4-248w). `debug@4.4.2` is [GHSA-4x49-vf9v-38px](https://github.com/debug-js/debug/security/advisories/GHSA-4x49-vf9v-38px) and also MAL-2025-46974 / CVE-2025-59144. Maintainer thread: [chalk#656](https://github.com/chalk/chalk/issues/656). The bad versions were live for about two hours. The PRD's "at least 18 packages" matches the public writeups of that campaign.
- Mar 17, 2026: Dependabot malware alerts for npm, opt-in, GitHub Advisory Database. [Changelog](https://blog.github.com/changelog/2026-03-17-dependabot-now-detects-malware-in-npm-dependencies/).
- Apr 7, 2026: those alerts can be assigned to Copilot, Claude, or Codex, and that assignment requires GitHub Code Security plus a Copilot plan with coding-agent access. [Changelog](https://github.blog/changelog/2026-04-07-dependabot-alerts-are-now-assignable-to-ai-agents-for-remediation/). The "small teams have neither" line is fair.
- Apr 10, 2026: GitGuardian showed Dependabot and Renovate opening and sometimes merging the malicious axios release within minutes. [Writeup](https://blog.gitguardian.com/renovate-dependabot-the-new-malware-delivery-system/). That is the reason a review step exists. An automatic bump is how this malware spreads. The review has to be a real OSV re-query, not theater.

Pitch in one sentence, and put it in the Agentverse README: BlueDesk pins a known-malicious npm version and opens the pull request, which is the action that does not require GitHub Code Security or a Copilot coding agent.

## 3. Critiques, ranked

### 1. Critical. The two-round rule is false for the demo packages

Live calls, this night:

`POST https://api.osv.dev/v1/query` and `POST https://api.osv.dev/v1/querybatch`.

| Version | Advisories returned |
| --- | --- |
| chalk@5.6.1 | MAL-2025-46969 |
| chalk@5.6.0 | none |
| chalk@5.6.2 | none |
| debug@4.4.2 | GHSA-4x49-vf9v-38px and MAL-2025-46974 |
| debug@4.4.1 | none |
| debug@4.4.3 | none |

The GHSA range on debug is `introduced 4.4.2`, `fixed 4.4.3`. The MAL records come back as an exact version list, not as a "fixed" event. There is no lowest-fixed version that still has an advisory.

The OSV HTML page for MAL-2025-46969 also renders an affected line that includes `5.*`. The query API, which is what [osv-scanner](https://github.com/google/osv-scanner) uses, does not flag 5.6.0 or 5.6.2. Implement against `/v1/query` and `/v1/querybatch`. Do not reimplement range matching from the human page.

npm registry, same night: `chalk@5.6.0` and `chalk@5.6.2` exist; `debug@4.4.1` and `debug@4.4.3` exist. `chalk@5.6.1` and `debug@4.4.2` have publish timestamps (13:13 and 13:12 UTC on Sep 8, 2025) and are absent from `versions`. npm unpublished them. A `package.json` may still name them. `npm install` on the demo repo will fail. The agent reads the file and queries OSV. It never installs.

How the two rounds actually work, and still show one agent changing the next action:

- Round 1, Patch pins only chalk `5.6.1` to `5.6.0`.
- Supply re-reads `package.json` from the pull request branch and re-queries OSV. debug@4.4.2 is still MAL-2025-46974 / GHSA-4x49-vf9v-38px. Supply sends those ids back. Patch's next commit is forced by that reply.
- Round 2, Patch pins debug `4.4.2` to `4.4.1`. Supply re-queries, both clean, posts the approval comment.

That is a real correction. Max two rounds, not three.

Classification rule, one function, no model: if any id or alias starts with `MAL-`, the action is pin to the previous version that `/v1/query` returns empty for (`5.6.0`, `4.4.1`). A GHSA `fixed` event does not win over a MAL id. debug's 4.4.3 is a clean cache-bust the maintainer published on Sep 13, and the pull request body should name it as the scheduled follow-up. The urgent action is the pin, plus a sentence telling the human to rotate secrets from a different machine. The agent does not rotate anything.

Vendor a four-line override table for these exact versions so a range change at 7:00 AM cannot flip the demo. The table is the fallback when OSV is down. The live query is what you show when it is up.

### 2. Critical. Five agents is the overhead that eats the night

Every extra process is another seed, another port, another mailbox click, another Almanac registration, another timeout, and another place a message can sit. The official hackathon starter is already this shape and it stops at three: [fetch-hackathon-quickstarter](https://github.com/fetchai/innovation-lab-examples/tree/main/fetch-hackathon-quickstarter) runs an orchestrator, Alice, and Bob as three processes, each with its own mailbox, each connected by hand in the inspector. Its README does not use a Bureau.

Answers to the PRD's open questions, from the docs:

- **Bureau.** [Bureau](https://uagents.fetch.ai/docs/guides/bureau) runs several local agents in one process. Hosted Agentverse forbids it: "Use of Bureau is not allowed as each Agent project can contain only a single Agent." [Allowed imports](https://docs.agentverse.ai/documentation/advanced-usages/allowed-imports).
- **Mailbox plus Bureau.** The [mailbox guide](https://uagents.fetch.ai/docs/agentverse/mailbox) shows one mailbox agent and a second agent as a separate process. It says each local agent that should receive mail needs its own mailbox. Do not spend the night proving that a `mailbox=True` Lead can sit inside a Bureau with four workers. Copy the quickstarter: one process per agent.
- **Who needs a mailbox.** Only the Lead talks to ASI:One, so only the Lead must have `mailbox=True` and `publish_agent_details=True`. Supply and Patch can be local processes on localhost that the Lead `ctx.send`s to. Give them mailboxes only if a 20-minute spike shows Lead cannot reach localhost. Five public mailboxes means five agents any ASI:One user can poke.
- **Hosted agents.** Globals reset every invocation. `Agent(...)` name, seed, and address are ignored because the platform already set them. `requests`, `httpx`, and `cosmpy` are on the allowlist, so OSV, the GitHub API, and FET verification can run hosted. State goes in `ctx.storage`, and the GitHub token goes in an Agentverse secret (`avctl hosting secret set`), never in the source. Hosted is the uptime fallback if the laptop cannot stay awake until 4:00 PM. It is a bad place to iterate at 2:00 AM.

Internal messages use your own `Model`s (`RepoScanRequest`, and the rest of the PRD's list). They do not use the chat protocol. The chat-protocol tutorial exists to stop ack-and-reply loops: both sides answering every `ChatMessage` floods. [Chat protocol](https://innovationlab.fetch.ai/resources/docs/agent-communication/agent-chat-protocol). Only the Lead includes `chat_protocol_spec`, with `publish_manifest=True`.

Collapse the cast:

| PRD role | Tonight |
| --- | --- |
| Lead | The only ASI:One agent. Chat protocol plus payment protocol. |
| Vulnerability | Supply, a second process. OSV query, classification, re-query of the PR branch. |
| Threat intel | A function inside Supply. The "Threat intel said MAL-2025-46969" line is still said out loud in the final chat message. |
| Patch | A third process. Applies the version list Supply sent. Opens and updates the pull request. Comments with the ids Supply returned. |
| Review | The second call to Supply. A fourth process adds a mailbox and no new decision. |

Two influence edges, which is the PRD's real goal: Supply's verdict chooses pin versus bump, and Supply's reject-with-ids chooses Patch's second commit.

`create-fetch-agent` has a build type "Multiple agents (ASI:One routes between them)" with no orchestrator. [Overview](https://innovationlab.fetch.ai/resources/docs/create-fetch-agent/overview). That hands the choreography to the ASI:One planner. The planner will not reliably run scan, pin, reject, pin again. Do not scaffold that build type. The payment build type and the quickstarter orchestrator are the skeletons.

### 3. Critical. Payment is real, and the generic doc will mislead the coding agent

What is true, and what to copy:

- Import from `uagents_core.contrib.protocols.payment`. Protocol name `AgentPaymentProtocol`, version `0.1.0`.
- Spec roles: seller sends `RequestPayment`, `CancelPayment`, `CompletePayment`. Buyer sends `CommitPayment`, `RejectPayment`. [Guide](https://uagents.fetch.ai/docs/guides/agent-payment-protocol).
- Instantiate `Protocol(spec=payment_protocol_spec, role="seller")`. The wrong role raises a locked-spec error.
- Lead is the seller. That part of the PRD is right.
- The worked path is [fet-example](https://github.com/fetchai/innovation-lab-examples/tree/main/fet-example), documented at [FET image agent](https://innovationlab.fetch.ai/resources/docs/examples/agent-transaction/fet-image-agent-payment-protocol). Copy `payment.py`. Do not retype it from the generic guide.
- `Funds(currency="FET", amount="0.1", payment_method="fet_direct")`. Amount is a string. `0.1` matches the example. Keep it.
- `recipient` is the agent's Fetch wallet (`fetch1...` from `agent.wallet`), not the `agent1q...` address. The generic USDC/Skyfire sample uses `ctx.agent.address`. That is a different rail. Using the agent address as a FET recipient fails verification.
- Metadata includes `fet_network`: `stable-testnet` when `FET_USE_TESTNET=true`.
- On `CommitPayment`, read `metadata["buyer_fet_wallet"]` or `metadata["buyer_fet_address"]`. If it is missing, the example logs and sends `CancelPayment`. Verification is `LedgerClient.query_tx` against a `transfer` event: recipient, sender, and amount in `atestfet` (18 decimals). Network config is `NetworkConfig.fetchai_stable_testnet()`. Mainnet denom is `afet`. Leave `FET_USE_TESTNET=true`.
- Doc pin: `uagents==0.25.5`, `uagents-core==0.4.9`, plus `cosmpy`. The GitHub `fet-example` requirements file may still say `0.23.6`. Prefer the doc pin.
- Unique `AGENT_SEED_PHRASE` and `AGENT_NAME`. The sample seed `asi-imagen-agent` is shared by everyone who cloned the tutorial.
- Testnet faucet the older TransactAI docs point at: [companion Dorado accounts](https://companion.fetch.ai/dorado-1/accounts), linked from [TransactAI](https://innovationlab.fetch.ai/resources/docs/1.0.4/examples/transactAI/). The hosted allowlist also shows `aerial.faucet.FaucetApi.get_wealth` for the agent wallet. The wallet that must hold test FET is the one ASI:One will pay from, which is the human's wallet, not only the agent's.

What is false in the generic guide, so the coding agent does not "fix" a correct implementation: the field comments say the seller sends `CommitPayment` and the buyer sends `CompletePayment`, and the "Running the Agents" paragraph repeats that. The spec roles, the `seller.py` on that same page, and fet-example all go the other way. Follow the spec and fet-example. The guide's "Last updated" line is March 25, 2025.

Send `RequestPayment` from the chat handler immediately, before GitHub or OSV, on the paid utterance only. A community hackathon writeup (AgenticHire) claims the card renders only if the request arrives immediately. This review did not find that sentence in Fetch's docs. It is cheap to obey and expensive to discover at 7:00 AM.

Flow C is the wrong place to put it. A new urlscan is slow, keyed, and asynchronous. Put payment on its own utterance, `pay`, in a fresh chat. Success is a `CompletePayment` log line and a one-line receipt in chat. Rejection leaves the free tools working. The pull request does not wait on FET.

`cosmpy` is an allowed hosted import, so payment can run hosted later. Tonight, spike it locally by copying fet-example.

### 4. High. ASI:One progress messages are not a promised UI

The PRD's open question is the right question, and the acceptance test depends on the optimistic answer.

What the docs do say:

- A `ChatMessage` has a list of content blocks. One reply can contain several `TextContent`s.
- The innovation-lab ASI:One example sends one reply and appends `EndSessionContent(type="end-session")`. [Example](https://innovationlab.fetch.ai/resources/docs/examples/chat-protocol/asi-compatible-uagents).
- The ASI:One tutorial helper defaults `end_session=False`, and its finished weather sample replies once. [Tutorial](https://docs.asi1.ai/documentation/tutorials/agent-chat-protocol).
- Interactive cards allow one `MetadataContent` card per message. A second card is a second `ChatMessage`. [Cards](https://innovationlab.fetch.ai/resources/docs/interactive-cards/asi-interactive-cards).

This review did not find a sentence that says ASI:One paints every intermediate `ChatMessage` as its own bubble before the user types again. Design the demo so it does not matter. The final `TextContent` contains the trace verbatim:

> Supply queried OSV for chalk@5.6.1 and got MAL-2025-46969. Action: pin to 5.6.0, urgent, rotate secrets. Supply queried debug@4.4.2 and got GHSA-4x49-vf9v-38px and MAL-2025-46974. Round 1 pinned chalk only. Supply re-queried the pull request branch, debug was still present, and sent those ids back. Round 2 pinned debug to 4.4.1. Supply re-queried and approved.

That single message satisfies acceptance check 3 even if every progress bubble is swallowed. In the first hour, send one intermediate `ChatMessage` with no `EndSessionContent`, then the final one with it. If the intermediate does not show up in ASI:One, stop sending intermediates. Extra bubbles that never close the session are how the UI spins.

Chat the agent by address (`@agent1q...` or the profile button). Name search is a second check, not the demo. The planner rewrites user text when it routes. A direct message is the deterministic path. Parse by extracting a `github.com/owner/repo` URL or an `http` URL from whatever text arrives. The exact sentence "Is github.com/... safe?" is a demo script, not a parser.

`publish_agent_details=True`, `publish_manifest=True` on chat and on payment, and an Agentverse README whose first line is the address. Add the `innovationlab` and `hackathon` badges other teams put on profiles. They are how those events' search expects to find you. Ten minutes. Confirm on the Sphere whether the category is required.

### 5. High. The demo is not idempotent, and the token is a loaded gun

Acceptance check 7 is three fresh chats in a row. That requires a reset command that:

- restores `package.json` on the default branch to the two bad pins,
- closes pull requests the bot opened,
- deletes the bot's branch.

Run it between dry runs. Put it in the README. A judge who messages the agent at 1:30 PM will otherwise hit a clean repo and conclude the agent does nothing.

The agent is world-callable once it is on ASI:One. Constrain it in code:

- One allowlisted `owner/repo`. Any other GitHub URL gets a refusal sentence.
- Fine-grained PAT, that one repo only, Contents read/write and Pull requests read/write. No Administration, no Workflows, no Secrets.
- Token in `.env` or an Agentverse secret. Never in the repo, never in a hosted file, never in a chat reply.
- Patch only changes `package.json` versions. It does not regenerate a lockfile. The pull request body says so, and says not to merge it into a production app. The bad versions are unpublished, so this repo is a fixture, not an installable app.
- One scan per sender per minute.

Opening the pull request is the GitHub REST API from Patch: get the default branch SHA, create a branch, update the file, open the pull request, comment on the issue thread. [Github Pull Request Agent](https://agentverse.ai/agents/details/agent1qtjamlz8u3nrlmsx7c70vvysdzqknxr638aekn22rewr8aj4vwjrqnsyuxy) (`agent1qtjamlz8u3nrlmsx7c70vvysdzqknxr638aekn22rewr8aj4vwjrqnsyuxy`, category `fetch-ai`, about 104k interactions, active, hosted, README updated Dec 5, 2026) lists open pull requests for an org/repo. It does not open them. Its readme points at `fetchai/uAgent-Examples`, and that tree returned 404 when fetched tonight. Github Organisation Agent (`agent1q20jn039g90w7lv8rch2uzjwv36tm5kwmsfe5dqc70zht27enqpkcjewdkz`) returned a recent success rate of 0.0 in the same search response. Those agents are evidence that Fetch wraps the GitHub API as read-only. They are not a write path. Do not hand them your token, and do not block the demo on them.

### 6. High. Flow B and Flow C, as specified, are an open relay

Any ASI:One user can send any URL. The non-goal that forbids active scanning applies to "look up this link" the moment the agent itself GETs the URL, or submits it to a live scanner that visits it from the agent's account.

- urlscan search is unauthenticated and does not visit the URL. Confirmed tonight: `GET https://urlscan.io/api/v1/search/?q=domain:example.com&size=1` returned 200.
- A new urlscan submit visits the URL, needs an API key, and returns later. That is Flow C. Cut it.
- VirusTotal's public tier is on the order of 4 requests/minute and needs a key. A missing key at 6:00 AM should not fail the demo. Commercial VT is a roadmap line, and the PRD already says that.
- RDAP domain age is a weak signal and another timeout. Cut it tonight.
- Fetching the URL from the agent process is SSRF. Cloud metadata and localhost are one pasted URL away.

Link check that can ship: two fixtures, plus a live urlscan search when the network works.

- Flagged: `https://testsafebrowsing.appspot.com/s/phishing.html` (Google's Safe Browsing test URL).
- Clean: `https://example.com`.

Check in a JSON file with two evidence lines each, recorded tonight or whenever you build it, and label the reply `cached` or `live`. Acceptance check 5 passes with the wifi off. If the live search disagrees with the fixture, show the fixture and log the disagreement. The demo script uses these two URLs and no others.

### 7. Medium. Determinism is the right call, and it has a boundary

No LLM on the verdict path is correct. OSV plus a pin table returns the same answer three times. The [security-scanner-agent](https://github.com/fetchai/innovation-lab-examples/tree/main/security-scanner-agent) example is the tempting wrong reuse: it sends code to ASI:One and parses JSON. That is a different product, it is nondeterministic, and it scans source, not package versions. Leave it.

The ASI:One weather tutorial's structured-output agent (`agent1qtlpfshtlcxekgrfcpmv7m9zpajuwu7d5jfyachvpa4u3dkt6k0uwwp2lct` in [the tutorial](https://docs.asi1.ai/documentation/tutorials/agent-chat-protocol)) is also an LLM hop. Do not use it to parse "yes".

`yes` counts only when `ctx.storage` for that sender says a confirmation is pending. Any other yes is a no-op with a one-line reminder. Store the pending state by sender. Hosted agents wipe globals, so storage is the only option if you move there. Clear it when the pull request is opened and when you send `EndSessionContent`.

### 8. Medium. Agentverse "integrations" will not open the pull request or post to Discord

The November 2026 Agentverse changelog lists "Agent tool integrations — connect your agents to Google Calendar, Slack, and more," with a blog at `https://agentverse.ai/blog/agent-tool-integration`. [Docs index](https://docs.agentverse.ai/llms.txt). Fetched tonight, that blog URL returned an empty body, so this review will not claim a GitHub, Telegram, or Discord connector exists there. The named examples are Calendar and Slack, and they are hosted-agent tool connectors. They are not a general "call an integration" API for a local uAgent.

Telegram in the Fetch docs is the other direction. The OpenClaw `fetch-agents` skill lets a human talk to an Agentverse agent from Telegram. [Guide](https://innovationlab.fetch.ai/resources/docs/examples/openclaw/fetch-agents-skill). It does not give BlueDesk a channel to push an alert into. A Discord incoming webhook is about fifteen lines and is still cut. The pull request URL in the ASI:One reply is the alert.

Agentverse MCP (`https://mcp.agentverse.ai/sse` and `https://mcp-lite.agentverse.ai/mcp`) manages agents, storage, secrets, and search. [MCP docs](https://docs.agentverse.ai/documentation/advanced-usages/agentverse-mcp). It is not threat intel. Useful to the coding agent that deploys you. Useless inside the demo.

### 9. Low. The business model and the roadmap are fine, and they are not tonight

Free link check, paid deep scan, paid repo fix, monthly watch: good pitch copy for the video's last fifteen seconds. The only price you implement is `0.1` testnet FET on the `pay` utterance. No Stripe, no monthly job, no second ecosystem.

Screenshot input via `ResourceContent` is a real protocol type. [Chat protocol models](https://innovationlab.fetch.ai/resources/docs/agent-communication/agent-chat-protocol). A urlscan screenshot, if you ever have one, is a markdown link. `ResourceContent` stays on the roadmap.

The line about never using a robinhood.com account can stay a non-goal. It does not need a feature.

## 4. Improvements

Hours are build hours for an agent writing the code, including a short smoke test, assuming the GitHub token and the Agentverse login already exist. They are not calendar estimates. The keep-list sums to about nine hours and will not all fit. Section 7 is the order to drop them in.

| Change | Tag | Hours | Why |
| --- | --- | --- | --- |
| Lead only, mailbox, chat protocol, manifest, address on the first line of the profile README | keep | 1.0 | This is three of the six requirements. Nothing else matters until a fresh ASI:One chat gets a reply with `EndSessionContent`. |
| 45-minute payment spike: clone fet-example, unique seed, fund the human Dorado wallet, one `CompletePayment` | keep | 0.75 | Find out at 12:45 AM whether payment works. Finding out at 7:00 AM is how the PR demo dies. |
| OSV `querybatch` plus the MAL-wins pin rule plus a four-line override table | keep | 1.5 | The product. Deterministic. |
| Demo repo: one `package.json`, two bad pins, allowlist, fine-grained PAT, reset script | keep | 0.75 | Replay. Safety. |
| One pull request that pins both packages, with the secret-rotation sentence in the body | keep | 1.25 | The hire. If time dies, this is the PR you show. |
| Split into Lead, Supply, Patch. Round 1 pins chalk only. Supply's re-query forces round 2. | keep | 1.25 | The multi-agent bonus, done with a rule OSV will actually fail. |
| Final chat message contains the trace in the text | keep | 0.25 | Acceptance check 3 without a UI gamble. |
| Link check: two fixtures, optional live urlscan search, no GET of the URL | keep | 0.75 | Second utterance. Survives VT being absent. |
| If the spike worked, a `pay` utterance that only returns a receipt | keep | 0.5 | Bonus points. Off the PR path. |
| Three dry runs from fresh chats, reset between them | keep | 0.75 | Acceptance check 7. |
| Profile, shared chat URL, two-minute video, README with the script | keep | 0.5 | Sibling events required these. Confirm against the Sphere. |
| Threat intel as its own process | cut | saves ~1.5 | Same function, another mailbox. |
| Review as its own process | cut | saves ~1.0 | Second call to Supply. |
| Flow C, new urlscan behind payment | cut | saves ~2 | Slow, keyed, and the wrong side of the active-scan non-goal. |
| Telegram, Discord, Slack, Agentverse tool connectors | cut | saves ~0.5 | The PR link is the notification. |
| RDAP, live VirusTotal | cut | saves ~0.5 | Key and timeout. Fixture covers the acceptance test. |
| Interactive cards for the yes/no | roadmap | 1.5 later | Bonus, two reply shapes, silent fallback to text if the payload is invalid. Text `yes` is the path. |
| `ResourceContent` screenshots | roadmap | — | Protocol exists. Not needed for a link. |
| PyPI, lockfile regeneration, Renovate config | roadmap | — | Demo is exact versions in `package.json`. Say that in the PR body. |
| GuardDog on the tarball, Socket score | roadmap | — | Real tools. They download or need a token. After the weekend. |
| Monthly repo watch, agent-to-agent payments | roadmap | — | Pitch copy. |
| DNS-TXT passive exposure check (headers, cert, public DNS only) | roadmap | a weekend | The safe cousin of the scanner idea. No payloads. |
| ARTEX or any active scanner, including a public Juice Shop mode | cut | — | Section 6. |
| `create-fetch-agent` "ASI:One routes between experts" | cut | — | No orchestrator. |
| security-scanner-agent as the vulnerability engine | cut | — | LLM code review. Wrong layer. |
| Delegating the pull request to a marketplace GitHub agent | cut | — | The popular one only lists PRs, and you would be handing it a token. |

Add, and this is part of keep, not a new product: an in-process switch `DEMO_INPROCESS=1` that runs the same Supply and Patch functions inside the Lead process. If mailbox routing between the three processes is still failing at 5:30 AM, flip the switch, open the pull request, and be honest in the video that the multi-agent messages are the other mode. A green pull request beats a dead Bureau.

## 5. Reuse map

Inherit the behavior. Do not import a second framework into the demo process unless the row says to run it.

| BlueDesk piece | Inherit | URL | What to take | Tonight |
| --- | --- | --- | --- | --- |
| Process layout | fetch-hackathon-quickstarter | https://github.com/fetchai/innovation-lab-examples/tree/main/fetch-hackathon-quickstarter | Three processes, three seeds, Lead mailbox, inspector steps in its README. Video: https://youtu.be/FPsl3cSIGQw | Yes, as the skeleton. Stop at three. |
| Chat reply shape | ASI-compatible uAgent example | https://innovationlab.fetch.ai/resources/docs/examples/chat-protocol/asi-compatible-uagents | Ack, then one `ChatMessage`, `EndSessionContent` on the last one, `mailbox=True`, `publish_agent_details=True`, manifest published. Protocol `AgentChatProtocol` 0.3.0 from `uagents_core.contrib.protocols.chat`. | Yes. |
| Payment | fet-example `payment.py` | https://github.com/fetchai/innovation-lab-examples/tree/main/fet-example and https://innovationlab.fetch.ai/resources/docs/examples/agent-transaction/fet-image-agent-payment-protocol | Seller role, `fet_direct`, wallet recipient, `buyer_fet_wallet`, `query_tx`, `CompletePayment` / `CancelPayment`. | Spike first. Integrate only if the spike gets one receipt. |
| Advisory lookup | OSV API, the same call osv-scanner makes | https://github.com/google/osv-scanner (Apache-2.0, about 11.7k stars) and https://api.osv.dev/v1/querybatch | `package.name`, `ecosystem: npm`, `version`. Do not shell out to the Go binary tonight. The HTTP call is the product. | Yes. |
| Known-malicious list | OpenSSF malicious-packages | https://github.com/ossf/malicious-packages | The override table's source of truth if you ever widen past two packages. For tonight, hardcode the four versions you queried. | Table only. |
| GitHub read examples | Agentverse utility agents | PR lister `agent1qtjamlz8u3nrlmsx7c70vvysdzqknxr638aekn22rewr8aj4vwjrqnsyuxy`, org agent `agent1q20jn039g90w7lv8rch2uzjwv36tm5kwmsfe5dqc70zht27enqpkcjewdkz`, repos agent `agent1q2y88hyl59zwkl4tvl6kwm4y39kt5rhknr88y9v3z5zzt8dwhrt72rgvmul`. Search: `POST https://agentverse.ai/v1/search/agents` ([API ref](https://docs.agentverse.ai/v-1/api-reference/search/agents)). | Proof that a GitHub agent on the marketplace is a read wrapper. Write path stays in your process, GitHub REST, your token. | Do not call them in the demo. |
| Link evidence shape | urlscan search API, plus a checked-in fixture | https://urlscan.io/api/v1/search/?q=domain:example.com&size=1 | Search only. Historical result, no submit. | Yes, behind the fixture. |
| Phishing fixture | Google Safe Browsing test URL | https://testsafebrowsing.appspot.com/s/phishing.html | A URL that is supposed to be flagged. Pair with https://example.com. | Yes. |
| Defang and summarize, if you touch live intel | threatintel-mcp | https://github.com/ChristianPresley/threatintel-mcp | Defang indicators in anything you print (`http` to `hxxp`, dots in domains). Rate-limit. Treat tool output as untrusted text. Do not run this MCP in the demo. | Copy the habit, not the server. |
| Heuristic malware scan | GuardDog | https://github.com/DataDog/guarddog (Apache-2.0, about 1.3k stars) | `guarddog npm scan <pkg> --version <v>` downloads the tarball and runs YARA. Right tool, wrong night. Also the bad versions are unpublished, so a scan of 5.6.1 cannot download. | Roadmap. |
| Install-time policy | Socket CLI / Socket Firewall | https://github.com/SocketDev/socket-cli and https://docs.socket.dev/docs/socket-npm-socket-npx | `socket npm` blocks critical alerts before install. Needs a token for the useful tier. Does not open a pull request. | Roadmap. |
| LLM code scan | security-scanner-agent | https://github.com/fetchai/innovation-lab-examples/tree/main/security-scanner-agent | A Bureau of two agents and a chat-protocol scanner. Useful as a Bureau sample. Wrong verdict engine. | Do not use. |
| Deploy and search helpers | agentverse-skills | https://github.com/fetchai/agentverse-skills | `agentverse-deploy`, `agentverse-search`, `agentverse-chat`. Apache-2.0. Skills for the coding agent, not for BlueDesk's runtime. Known-active list in that README is DALL-E and a technical-analysis agent, verified by them on Apr 21, 2026. Neither helps this demo. | Optional for deploying. |
| Curated popular agents | OpenClaw fetch-agents catalog | https://innovationlab.fetch.ai/resources/docs/examples/openclaw/fetch-agents-skill | Average, Asset Signal, Technical Analysis, DALL-E, ASI1-Mini, Translator, Github Organisation, Tavily. Calls take 30–60 seconds and the targets go offline. Tavily adds a key and nondeterminism. | Do not call them from Lead. |
| Marketplace rank | Live search, this night | `POST https://agentverse.ai/v1/search/agents` with `sort=interactions` | Top of the interaction chart is home-energy and catalogue agents, not security. A relevancy search for `urlscan` returned zero agents. `virustotal` returned one inactive mailbox agent. There is no popular supply-chain agent to delegate to. | Nothing to inherit. |
| Scaffold to avoid | create-fetch-agent multi-agent type | https://innovationlab.fetch.ai/resources/docs/create-fetch-agent/overview | ASI:One routes by description. No Lead. | Avoid. |
| Offensive framework | ARTEX | https://github.com/BaaRai/ARTEX | See section 6. | Cut. |

Innovation Lab examples repo, for the README citation: https://github.com/fetchai/innovation-lab-examples (MIT, about 1.6k stars). Pinned stack the docs keep repeating: Python 3.10+, `uagents==0.25.5`.

## 6. Offensive-security agent

Cut it. The PRD's non-goal is the right decision. Make it louder, because the thing the owner called Artx is not a vague idea.

**What it is.** ARTEX is an autonomous multi-agent penetration-testing platform. A planner splits a goal into intents, workers run real tools, and results go back into an asset graph and an exploration graph. Original author: GitHub user Autumn-27, published July 2026, won Baidu's Agent+ red-team challenge that September, unpublished the original repo on October 8, 2026. Picus, Nov 18, 2026, documents later use in real intrusions and calls it a pentest platform and an offensive C2, with workers shelling out to ordinary attack tools. [Picus](https://www.picussecurity.com/resource/blog/artex-in-the-wild-how-threat-actors-weaponize-an-ai-pentesting-agent). The Hacker News wrote up the fork wave after the takedown: [Dec 2026 piece](https://thehackernews.com/2026/12/artex-was-taken-down-but-7596-new.html).

**What is on GitHub tonight.** The maintained community continuation is [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX): 32,412 stars when queried, AGPL-3.0, last push 2026-12-05, self-hosted Go binary plus embedded Next.js, PostgreSQL, an LLM endpoint, scope rules and approval gates. A red-team fork, [Bluestar-coder/ARTEX-RedTeam](https://github.com/Bluestar-coder/ARTEX-RedTeam), is also AGPL and describes attack-chain progression. AGPL matters: a modified ARTEX that you let ASI:One users reach over the network has to ship its source to those users. That is a license obligation on top of the safety problem, and it is not a hackathon task.

**Why a "safe mode" still loses.** The failure mode the PRD already names is the whole problem. The agent is discoverable by anyone with an ASI:One account. A DNS TXT proof of ownership is a real control, and it is also a weekend project with a sharp edge: a bug in the check, a stale TXT, or a subdomain mixup turns BlueDesk into a public attack proxy aimed at whatever the user typed. "Only the user's GitHub repo" does not make an offensive scanner safe, and it is not ARTEX's model anyway. A bundled OWASP Juice Shop is the standard local lab, and it stays safe only if the target is hardcoded and every other target is refused. Wiring that, proving the refusal, and keeping Juice Shop up is several hours that do not move the Fetch score. A public chat surface that runs exploits, even against a demo app, is the demo a Fetch engineer should refuse to click.

Judging value is low. The prize is Best Use of Fetch.ai. ARTEX's stack is Go, Postgres, and someone else's LLM. The Fetch-shaped work, chat protocol, discovery, a pull request, a copied payment, is already the whole night. The risk is a disqualification and a story you do not want, for a feature the PRD correctly listed as a non-goal.

**What to say if someone asks.** The review step is the defensive control: Patch cannot declare victory, Supply re-queries OSV on the branch it just wrote, and a leftover MAL id forces another commit. That is the "agents checking agents" story, and it uses the same incident the pitch is about. A passive exposure check for a domain the user has proven with a DNS TXT record, limited to public DNS, certificate transparency, and response headers, can sit on the roadmap under its own name. Do not call it ARTEX. Do not vendor the repo. Do not shell out to it. Do not put nmap, sqlmap, or a browser exploit behind the Lead.

## 7. Must ship by 8:00 AM, and the order

### Scope that is in

One Lead on ASI:One. Two local workers, Supply and Patch. One allowlisted demo repo. One `package.json` with `chalk@5.6.1` and `debug@4.4.2`. OSV plus the override table. A pull request with two commits and two comments, as specified in critique 1. The final chat message contains the trace. A link check that answers the two fixture URLs. A `pay` scene only if the 12:45 AM spike already produced a `CompletePayment`. Reset script. README with the address and the exact lines. Laptop stays awake, in tmux, until presentations end around 4:00 PM.

### Scope that is out

A fourth and fifth process. Flow C. Live VirusTotal. RDAP. urlscan submit. Cards. Screenshots. Discord and Telegram. Lockfiles. PyPI. Any scanner. Any marketplace agent in the request path. Any LLM in the verdict path.

### Demo script, write this into the README and do not improvise

Reset, then a fresh ASI:One chat, by address:

1. `check repo github.com/<owner>/demo-shop`
2. Wait for the findings. Reply `yes`.
3. Expect a pull request URL, both pins, both advisory ids, and the round trace.
4. New fresh chat. `check link https://testsafebrowsing.appspot.com/s/phishing.html` returns malicious with two evidence lines.
5. `check link https://example.com` returns clean.
6. Only if payment spiked green: new fresh chat, `pay`, approve 0.1 test FET on Dorado, see the receipt. Reject path: say so, and the free commands still work.

### Hour by hour, PT, Saturday Dec 5

Start at midnight. Stop adding scope when a block slips. Drop from the bottom of the priority list, not from the top.

| When | Do | Done means |
| --- | --- | --- |
| 12:00–12:45 | Lead only. Unique seed. `mailbox=True`. Chat protocol. Ack. Reply `pong` with `EndSessionContent`. Connect mailbox in the inspector while logged in. Chat it from ASI:One by address. | A fresh chat shows `pong`. Address written down. |
| 12:45–1:30 | Payment spike in a throwaway copy of fet-example. Unique seed. `FET_USE_TESTNET=true`. Fund the human wallet from the Dorado faucet. Approve once. | Log line shows `CompletePayment`, or payment is cut for the night. Do not debug past 1:30. |
| 1:30–3:00 | One Python function. `querybatch` the four versions. Print the table in section 3. Hardcode the override. Read a local `package.json`. Decide pins. No agents yet. | Running it twice prints the same two pins: chalk to 5.6.0, debug to 4.4.1. |
| 3:00–4:30 | GitHub REST from that same process. Allowlist. Create the demo repo with the bad `package.json`. Open a pull request that pins both. Comment. Write `make reset` and run it twice. | Two resets in a row each produce a new pull request. `npm install` is never called. |
| 4:30–5:45 | Split Supply and Patch into processes using the quickstarter pattern. Round 1 commits chalk only. Supply re-queries the branch and sends the debug ids. Round 2 commits debug. Lead's final message includes the trace. If cross-process send is still broken at 5:30, flip `DEMO_INPROCESS=1` and move on. | One ASI:One chat produces the pull request URL and the trace. |
| 5:45–6:30 | Fixture file for the two link URLs. Optional live urlscan search. Refusal for any other host is acceptable. No HTTP GET of the user URL. | Both scripted link lines pass with wifi on and, for the fixture, with wifi off. |
| 6:30–7:15 | Only if the 1:30 spike worked: move that seller handler onto Lead's `pay` utterance. RequestPayment goes out before any other call. PR flow untouched. | One receipt, or you revert `pay` and leave the spike recording for the video. |
| 7:15–8:00 | Three full script runs from fresh chats. Reset between them. Fix only failures of this script. | Three greens. Freeze the demo path. |
| 8:00–9:00 | Agentverse profile README, badges, shared chat URL, two-minute video of one clean run, public repo README with address, script, and reset. | A judge who was not in the room can repeat it. |
| 9:00–9:30 | Submit the way the Sphere says. Stop coding at 9:00. | Submitted. Agents still running. |

### If it breaks

| Failure | Fallback |
| --- | --- |
| Payment spike red at 1:30 | Cut payment. Mention the protocol in the video as bonus you attempted. The six requirements do not include it. |
| OSV timeout | Override table answers the two demo versions. Say "cached OSV result" in the reply. |
| GitHub 403 or branch protection | The PAT is wrong or the default branch is protected. Fix the token. Do not invent a second repo. |
| Cross-process messages fail at 5:30 | `DEMO_INPROCESS=1`. Show the pull request. Describe Supply and Patch as roles in one process, and be straight about it. |
| Round 2 will not fit | Ship the single pull request that pins both. The influence edge you still have is "MAL means pin, so Patch did not bump debug to 4.4.3." Weaker, and still true. |
| ASI:One swallows intermediate bubbles | You already put the trace in the final message. Stop sending intermediates. |
| ASI:One name search cannot find you | Demo by address. Put the address in the first line of the pitch. |
| Laptop cannot stay up until 1:30 PM | After the 8:00 freeze, deploy the in-process Lead as a hosted agent. `requests` and `cosmpy` are allowed. Bureau is not. Secrets in Agentverse, state in `ctx.storage`. Do not start this deploy before the local path is green. |
| urlscan search fails | Fixtures only. |
| A judge types a different repo or a random URL | Refusal sentence. That is the feature. |

### Priority if the clock slips

1. Lead replies in ASI:One.
2. The two OSV verdicts in that reply.
3. One real pull request pinning both packages.
4. The second round, where Supply's ids change Patch's next commit.
5. The two link fixtures.
6. Payment.
7. Everything in the cut column. It stays cut.

## 8. Open questions only the owner can answer

1. Did every teammate check in in person? The Luma eligibility line says no check-in, no prize. A working agent does not fix that.
2. What did the Friday 3–4 PM workshop and the ASI:One Sphere name as the submission checklist? Is there a seventh requirement, a required video, an Innovation Lab category, or a submission agent? This review could not find an SJSU hackpack. The Sphere wins over section 2.
3. Which GitHub user owns `demo-shop`, and can you mint a fine-grained PAT on that one repo tonight (Contents and Pull requests only)?
4. Which human Fetch wallet will click Approve, and does it already hold Dorado test FET? The agent's wallet receiving funds is not the same wallet.
5. Can the machine running Lead stay awake, on power, in tmux, from now until about 4:00 PM Saturday? If not, plan the hosted fallback and do not discover it at noon.
6. Are there four or fewer people on the team? The event cap is four. The agent count is unrelated, and it is three.
7. If the payment spike works, do you want `pay` in the live 1:30 PM demo, or only in the video? Default in this plan: live, on its own chat, and never on the pull request path.

## Sources checked

Event and sibling rules:

- https://luma.com/fetch-mldq
- https://www.fetch.ai/events/sjsu-fetch-a-thon-2026-lwmhcc0qbwrsaef
- https://innovationlab.fetch.ai/events/sjsu-fetch-a-thon-2026-lwmhcc0qbwrsaef
- https://innovationlab.fetch.ai/events/hackathons/fetch-a-thon-3/hackpack
- https://innovationlab.fetch.ai/events/hackathons/calhacks-13-0/hackpack
- https://innovationlab.fetch.ai/events/hackathons/mhacks-2026/hackpack
- https://innovationlab.fetch.ai/events/hackathons/dev-gathering-2k26/hackpack

Fetch APIs, read that night:

- https://innovationlab.fetch.ai/resources/docs/agent-communication/agent-chat-protocol
- https://innovationlab.fetch.ai/resources/docs/examples/chat-protocol/asi-compatible-uagents
- https://docs.asi1.ai/documentation/tutorials/agent-chat-protocol
- https://innovationlab.fetch.ai/resources/docs/interactive-cards/asi-interactive-cards
- https://uagents.fetch.ai/docs/guides/agent-payment-protocol
- https://innovationlab.fetch.ai/resources/docs/examples/agent-transaction/fet-image-agent-payment-protocol
- https://github.com/fetchai/innovation-lab-examples/tree/main/fet-example
- https://innovationlab.fetch.ai/resources/docs/1.0.4/examples/transactAI/
- https://companion.fetch.ai/dorado-1/accounts
- https://uagents.fetch.ai/docs/agentverse/mailbox
- https://uagents.fetch.ai/docs/guides/bureau
- https://docs.agentverse.ai/documentation/advanced-usages/allowed-imports
- https://docs.agentverse.ai/documentation/create-agents/hosted-agents
- https://docs.agentverse.ai/documentation/advanced-usages/agentverse-mcp
- https://docs.agentverse.ai/v-1/api-reference/search/agents
- https://docs.agentverse.ai/llms.txt
- https://innovationlab.fetch.ai/resources/docs/create-fetch-agent/overview
- https://innovationlab.fetch.ai/resources/docs/examples/openclaw/fetch-agents-skill
- https://github.com/fetchai/innovation-lab-examples/tree/main/fetch-hackathon-quickstarter
- https://github.com/fetchai/innovation-lab-examples/tree/main/security-scanner-agent
- https://github.com/fetchai/agentverse-skills

Live calls, this night:

- `POST https://api.osv.dev/v1/query` and `POST https://api.osv.dev/v1/querybatch` for chalk 5.6.0, 5.6.1, 5.6.2 and debug 4.4.1, 4.4.2, 4.4.3.
- `GET https://registry.npmjs.org/chalk` and `GET https://registry.npmjs.org/debug`.
- `GET https://urlscan.io/api/v1/search/?q=domain:example.com&size=1` returned 200.
- `POST https://agentverse.ai/v1/search/agents` without a token returned 200. The innovation-lab searching guide says a key is required. Both can be true for different deployments. Do not build a feature on the unauthenticated behavior.

Incident and malware tooling:

- https://osv.dev/vulnerability/MAL-2025-46969
- https://osv.dev/vulnerability/GHSA-4x49-vf9v-38px
- https://github.com/chalk/chalk/issues/656
- https://github.com/debug-js/debug/security/advisories/GHSA-4x49-vf9v-38px
- https://blog.github.com/changelog/2026-03-17-dependabot-now-detects-malware-in-npm-dependencies/
- https://github.blog/changelog/2026-04-07-dependabot-alerts-are-now-assignable-to-ai-agents-for-remediation/
- https://blog.gitguardian.com/renovate-dependabot-the-new-malware-delivery-system/
- https://github.com/google/osv-scanner
- https://github.com/ossf/malicious-packages
- https://github.com/DataDog/guarddog
- https://github.com/SocketDev/socket-cli
- https://docs.socket.dev/docs/socket-npm-socket-npx
- https://github.com/ChristianPresley/threatintel-mcp
- https://ai.virustotal.com/
- https://testsafebrowsing.appspot.com/s/phishing.html

ARTEX:

- https://github.com/BaaRai/ARTEX
- https://github.com/Bluestar-coder/ARTEX-RedTeam
- https://www.picussecurity.com/resource/blog/artex-in-the-wild-how-threat-actors-weaponize-an-ai-pentesting-agent
- https://thehackernews.com/2026/12/artex-was-taken-down-but-7596-new.html
