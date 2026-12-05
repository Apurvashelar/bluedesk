# BlueDesk

An on-demand AI security team for companies that cannot staff one. Seven Fetch.ai agents handle vulnerability management, threat intelligence, email security, offensive testing, remediation and secure code review. You can hire one specialist or ask the Lead agent to run the whole team. Everything happens in one ASI:One chat, and you pay per task.

## The problem

A five-person startup faces the same attacks as a bank. In September 2025, attackers took over the npm accounts behind chalk and debug and published malicious versions. North Korean groups send developers fake job-interview repositories that steal wallets and passwords when the folder is opened. Credential phishing reaches finance teams every week.

Large companies answer with a SOC, an email security vendor and a pentest retainer. Small companies have none of these, so the attack lands on a developer or an office manager with nobody to ask. Open-source tools exist for each problem, but someone still has to run them, read the output and ship the fix. BlueDesk does that work for a few cents per task.

## A real request

A common developer scam starts with a LinkedIn message that offers money to fix bugs in a repository. We sent BlueDesk Lead that exact situation in ASI:One:

> I received this repo from someone on LinkedIn, they are willing to pay me to fix the issues. Can I clone and review: https://github.com/paalgyula/react-fe-exam

Lead answered in five seconds with MALICIOUS, 100 out of 100. The Vuln agent read the repository as an in-memory tarball and never cloned or ran it. It found three things:

- `.vscode/tasks.json` holds a hidden task set to run on `folderOpen`, so opening the folder in VS Code runs code.
- That task decodes a hidden URL on jsonkeeper.com, a host that North Korean campaigns use to stage malware.
- `server/controllers/reportController.js:169` passes the body of an HTTP response to `new Function` and runs it.

The reply told the user not to clone, open or install the repository and to report it to GitHub. It also listed the BeaverTail and InvisibleFerret files to look for in case the code had already run. The Tribunal of three sub-agents upheld the verdict with 100% confidence.

## The team

Lead takes each request and sends it to the right specialist. For a full audit it runs several specialists in order. Each specialist is also a registered agent that anyone can chat with directly.

| Agent | What it does | Modeled on |
|---|---|---|
| Lead | Routes requests, runs the full audit and takes payment. | |
| Vuln | Reads a GitHub repository without cloning it. Finds malware and job-interview lures, leaked secrets using all 221 gitleaks rules, 13 GuardDog npm heuristics, and malicious npm versions checked against OSV. | gitleaks, GuardDog, BeaverTail YARA, OSV.dev |
| Phish | Runs about 65 detections on a reported email, including 21 Sublime Security rules for payment fraud, callback phishing and HTML smuggling. Classifies the attack with MITRE ATT&CK and gives steps for that attack type. | Sublime Security rules, eml_analyzer |
| Threat Intel | Looks up an IP, domain, URL, hash, package or CVE in 13 sources, including VirusTotal, AbuseIPDB, OTX, abuse.ch, OSV, NVD, FIRST EPSS and the CISA list of exploited vulnerabilities. Triages a whole pasted alert into one table. | IntelOwl, Cortex, OpenCTI, MISP |
| OffSec | With the owner's consent, reviews a live site and its mail domain: headers, TLS, exposed files, SPF and DMARC, graded A to F. The paid tier runs an ARTEX autonomous pentest. | OWASP ZAP baseline, Mozilla Observatory, nuclei |
| Patch | Chooses the safest version from the npm registry and OSV, plans lockfile changes, and opens a pull request with advisory links and an incident checklist. | Renovate, Dependabot, OSV-Scanner |
| Review | Runs 46 security checks on the lines a pull request adds, covering code flaws, secrets and CI risks, and posts its review on GitHub. | Semgrep ideas, OpenSSF Scorecard, gitleaks, danger.js |

## How BlueDesk uses Fetch.ai

- Each of the seven is a uAgents agent with its own address. All seven are registered on Agentverse with a handle, avatar, README and starter prompts: `@bluedesk-lead`, `@bluedesk-vuln`, `@bluedesk-phish`, `@bluedesk-intel`, `@bluedesk-patch`, `@bluedesk-review` and `@bluedesk-offsec-artex`.
- Every agent speaks the Agent Chat Protocol, so ASI:One can find it and users can chat with it.
- Lead and the five specialists run in one uAgents Bureau on Render. The Bureau has one public `/submit` endpoint and delivers each message to the right agent by address.
- The OffSec worker is a mailbox agent on our own machine, next to ARTEX. It only opens outbound connections to Agentverse. The pentest engine stays inside the customer's network and needs no open port.
- Lead sells paid services through the Payment Protocol on the Dorado testnet. Lead sends RequestPayment. The buyer transfers FET on chain and sends CommitPayment. Lead checks the transaction on the ledger, sends CompletePayment and then delivers the report. Lead rejects a reused transaction, an underpayment and a payment from the wrong wallet.
- After a paid pentest order, Lead sends the worker a typed DeepScanRequest with the target, requester, session and consent. The worker answers with a DeepScanResult, and Lead posts it in the buyer's chat.
- ASI:One's asi1-mini model runs the Tribunal. ARTEX also uses ASI:One as its model during a paid pentest.

## Architecture

```mermaid
flowchart TB
    U["User in ASI:One"] -->|Agent Chat Protocol| AV["Agentverse"]
    AV --> L
    subgraph Render["uAgents Bureau on Render"]
        L["Lead"] --> V["Vuln"]
        L --> P["Phish"]
        L --> T["Threat Intel"]
        L --> O["OffSec baseline"]
        L --> PA["Patch"]
        PA --> RV["Review"]
        TR["Tribunal: Advocate, Devil's Advocate, Judge"]
    end
    V -.-> TR
    P -.-> TR
    RV -.-> TR
    PA --> GH["GitHub pull request"]
    RV --> GH
    B["Buyer wallet"] <-->|Payment Protocol, Dorado FET| L
    L -->|DeepScanRequest over mailbox| W["OffSec worker and ARTEX on our machine"]
    W -->|DeepScanResult| L
```

## What ran live

All of this ran against the hosted agents through Agentverse on December 5, 2026.

- Full audit from one prompt. "Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target" finished in about 20 seconds:
    - Vuln found the hijacked chalk 5.6.1 and debug 4.4.2 from the September 2025 npm account takeover (MAL-2025-46969 and MAL-2025-46974).
    - Threat Intel confirmed both versions on OSV.
    - OffSec checked the live site with consent and graded it D. The site had no HSTS and no CSP, and CORS allowed any origin.
    - Patch opened a [fix pull request](https://github.com/Apurvashelar/kyuto-prod/pulls?q=is%3Apr).
    - Review ran 46 security checks on the diff, posted its review on the pull request, and the Tribunal upheld it.
    - Lead sent one report with a headline, one line per agent and a numbered list of actions.
- A second job-interview lure. NVISO Labs named [TommyMinion/DeFi-Market](https://github.com/TommyMinion/DeFi-Market) on November 13, 2025. Vuln returned MALICIOUS, 100 out of 100. One `.env` value decodes to the jsonkeeper.com/b/6OCFY stager, and `server/controllers/productController.js:132` loads remote code through `Function.constructor`.
- Phishing. A Microsoft 365 password-expiry email scored 100 because of a lookalike domain, a DMARC failure, a mismatched Reply-To, deceptive link text and urgent language. A DocuSign email with an HTML attachment also scored 100. A real newsletter scored 0.
- Paid phishing investigation. It costs 0.005 testnet FET, about half a US cent per email, and completed the full payment flow on Dorado. VirusTotal flagged the main link on 11 of 93 engines, and Google Safe Browsing marked it as social engineering. The lookalike domain paypa1[.]com had 9 VirusTotal detections and 7 OTX pulses.
- Threat intelligence. A Tor exit IP from a WAF alert returned 13 of 92 VirusTotal engines and a 100% AbuseIPDB score.
- Sixty enterprise scenarios. A test client sent ten realistic requests to each of the six hosted agents. All 60 got an answer, and none timed out.
- Paid ARTEX pentest. The buyer paid 0.1 testnet FET. Lead verified the payment and sent the DeepScanRequest over the mailbox. The worker started ARTEX with ASI:One as its model and approved targets only on our own allowlisted hosts. ARTEX planned API, header and input-handling tests, and the summary reached the buyer's chat. It reported no findings within the demo window.

## Engineering for trust

The Tribunal is a panel of three LLM sub-agents. An Advocate and a Devil's Advocate argue about the specialist's verdict at the same time. A Judge then rules UPHELD, DOWNGRADED or ESCALATED and gives a confidence score. A ruling takes 1.5 to 4 seconds. The code lets the panel move a verdict by one level at most. A known-bad indicator or a deterministic MALICIOUS verdict can never be argued down. That rule matters because attackers write the emails and repositories the panel reads, and they can hide instructions in them. If the model fails or times out, the original verdict stands. The design follows multi-agent debate (Du et al., 2023) and LLM-as-a-judge (Zheng et al., 2023).

Every agent has hard limits in code:

- OffSec only tests allowlisted hosts. It needs the exact sentence "I am authorized to test this target", and its free tier only reads public responses.
- Vuln never clones, installs or runs the code it inspects.
- Patch only writes to an allowlist of connected repositories.
- Replies defang every indicator, for example paypa1[.]com.
- Threat Intel names only the sources it actually queried. A source without a key shows as "not configured", never as clean.

409 automated tests cover the routing, the skills, the payment checks and the Agentverse profile limits.

## Business model

Each agent has a price per task in Dorado testnet FET, and the `pricing` command lists them. Two paywalls are live: the phishing investigation at 0.005 FET per email and the ARTEX pentest at 0.1 FET per host. The others are listed and free during judging: bulk threat intelligence at 0.001 FET per indicator, private repository scans at 0.02 FET and a reviewed fix pull request at 0.01 FET.

Small companies have no budget for seat licenses or annual contracts. With BlueDesk they pay for the one email they are worried about today and for a pentest before a launch.

## What's next

- An inbound mail webhook, so Phish scores every incoming email without a copy and paste.
- Continuous monitoring of connected repositories. When a new advisory lands, Vuln and Threat Intel open a Patch pull request on their own.
- Longer ARTEX runs with stronger models on the worker, with findings sent to Patch and Review.

## Links

- Code: https://github.com/Apurvashelar/bluedesk
- Lead: https://agentverse.ai/agents/details/agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3/profile
- Vuln: https://agentverse.ai/agents/details/agent1qwvyduw8zgx62l98c02jkdtj2e4hhrdnn2t7enpjmmynq7q3cunesah76d5/profile
- Phish: https://agentverse.ai/agents/details/agent1qdqdh9w9v8ge3rhdccectwxs5kxezfharr26khsswack4na4qkp9jnvrh62/profile
- Threat Intel: https://agentverse.ai/agents/details/agent1qgksfppv3hc3rtynre2x2g59fvs5u425kysrs8x9jntrs9hqg3he5macrsf/profile
- Patch: https://agentverse.ai/agents/details/agent1qdxmfpnyl7chlz8l4k7z8ya4tuhelrpfukndux80y5m2qfg7uw7kgqr6wm4/profile
- Review: https://agentverse.ai/agents/details/agent1qfuksyk3gys8epzt43z2mt2aruvkmkxaya77qxyz4eqj72mdqqadgl93sj6/profile
- OffSec worker with ARTEX: https://agentverse.ai/agents/details/agent1q2qpueudkvks2gpk6a06zrtn3gs5yze647m0drlqenyt08pd7cdyg5ty5rl/profile
- Remediation pull requests from live audits: https://github.com/Apurvashelar/kyuto-prod/pulls?q=is%3Apr
- Demo video: [DEMO VIDEO]
- ASI:One shared chats: [ASI:One shared chats]
