# BlueDesk

**An on-demand AI security team for companies that can't afford one.** Seven Fetch.ai agents cover vulnerability management, threat intelligence, email security, offensive testing, remediation and code review. You hire one agent or the whole team from a single chat, and you pay per task.

## The problem

Small companies and startups get the same attacks as enterprises: hijacked npm packages, fake job-interview repos, credential phishing. They can't fund Proofpoint, Material Security, a SOC or a pentest retainer, so these attacks usually land on a developer or an office manager with no one to ask. The open-source tools exist, but someone has to run them, read the output and ship the fix. BlueDesk does that work for cents per task.

## What BlueDesk is

BlueDesk works like a small security team. Lead takes the request, hands it to the right specialist, and runs multi-step jobs across several of them. Each specialist is also its own agent, so you can hire it directly.

- **Lead** (`@bluedesk-lead`). Routes requests, runs the one-prompt full audit, and sells paid services on the Payment Protocol.
- **Vuln.** Reads a GitHub repo as an in-memory tarball and flags malware, Contagious Interview lures, leaked secrets and malicious npm pins checked against live OSV.
- **Phish.** Email forensics: SPF/DKIM/DMARC, spoofing, lookalike domains, links, attachments, lure language, MITRE T1566 and a 0–100 risk score.
- **Threat Intel.** Enriches a URL, domain, IP, hash or `pkg@version` against VirusTotal, Google Safe Browsing, AbuseIPDB, AlienVault OTX, URLhaus, ThreatFox, MalwareBazaar, urlscan.io, OSV and RDAP concurrently, under a time budget, a VirusTotal rate limiter and a cache.
- **OffSec.** Runs a consent-gated passive web baseline with an A–F grade. The paid tier runs an ARTEX autonomous pentest.
- **Patch.** Opens a remediation pull request with exact pins, advisory links and an aftercare checklist.
- **Review.** Reviews the real PR diff as a separate step and posts its verdict on GitHub.

A **Tribunal** of three LLM sub-agents checks every Phish, Vuln and Review verdict before it reaches the user.

## How BlueDesk uses Fetch.ai

- **uAgents.** Each of the seven is a uAgents `Agent` with its own seed-derived address.
- **Agentverse registration.** All seven agents are registered on Agentverse, each with its own address, handle, avatar and README. Lead is `@bluedesk-lead`. The specialists are `@bluedesk-vuln`, `@bluedesk-phish`, `@bluedesk-intel`, `@bluedesk-patch` and `@bluedesk-review`. The OffSec worker is `@bluedesk-offsec-artex`.
- **Agent Chat Protocol and ASI:One.** Every agent speaks the Agent Chat Protocol, so ASI:One can find it and talk to it.
- **Bureau.** Lead and the five specialists run in one uAgents Bureau on Render. That gives one process and one public `/submit` endpoint, and the Bureau routes each envelope to the right agent by address.
- **Mailbox agent for on-prem work.** The OffSec worker is a mailbox agent on the team's own machine, next to ARTEX. It makes only outbound connections to Agentverse, so the pentest engine never leaves the customer-controlled network and needs no inbound port.
- **Payment Protocol on Dorado.** Lead is a Payment Protocol seller. Paid services sit in a small registry, each with its own price. The flow is `RequestPayment` → on-chain transfer → `CommitPayment` → ledger verification → `CompletePayment` → the report. Lead rejects reused transactions, underpayments and payments from the wrong sender.
- **Agent-to-agent messages.** After payment, Lead sends a typed `DeepScanRequest` (target, requester, session, consent) to the worker over the mailbox. The worker answers with `DeepScanResult`, and Lead relays it to the buyer's chat.
- **ASI:One as the LLM.** The Tribunal's three sub-agents run on ASI:One (`asi1-mini`). ARTEX also uses ASI:One as its model during the paid pentest.

## Architecture

```
User ── ASI:One ── Agent Chat Protocol ── Agentverse
                                              │
                    ┌─────────────────────────┴─────────────────┐
                    │  Bureau on Render (one /submit endpoint)  │
                    │  Lead ─┬─ Vuln ── Threat Intel (OSV, VT…) │
                    │        ├─ Phish                           │
                    │        ├─ OffSec baseline (passive)       │
                    │        └─ Patch ── Review ── GitHub PR    │
                    │  Tribunal (asi1-mini) checks verdicts     │
                    └─────────┬──────────────────────┬──────────┘
                              │                      │
             Payment Protocol (Dorado FET)   DeepScanRequest / Result
                              │                 over mailbox
                           Buyer                     │
                                        OffSec worker + ARTEX
                                        (team's own machine)
```

## Proof: what we ran live

All of this ran against production through Agentverse on Dec 5, 2026.

- **Full audit from one prompt.** `full audit Apurvashelar/kyuto-prod …` finished in about 20 seconds:
  - Vuln found the hijacked chalk 5.6.1 and debug 4.4.2, from the September 2025 npm account takeover (MAL-2025-46969, MAL-2025-46974).
  - Threat Intel confirmed both on OSV.
  - OffSec ran a consented passive baseline of the live site and graded it D: no HSTS, no CSP, CORS open to any origin.
  - Patch opened [PR #1](https://github.com/Apurvashelar/kyuto-prod/pull/1).
  - Review read the real diff, posted a 4/4 checklist on the PR, and the Tribunal upheld it.
  - An executive summary closed the run.
- **North Korean Contagious Interview lure.** [TommyMinion/DeFi-Market](https://github.com/TommyMinion/DeFi-Market) was named by NVISO Labs on Nov 13, 2025. Vuln read it from an in-memory tarball, never cloned or ran it, and returned MALICIOUS 100/100. The evidence: a base64 `.env` value that decodes to the `jsonkeeper.com/b/6OCFY` stager, and a `Function.constructor` remote-code loader at `server/controllers/productController.js:132`.
- **Phish.** A Microsoft 365 credential-harvest email scored 100/100 (lookalike domain, DMARC fail, Reply-To mismatch, deceptive link text, lure language, MITRE T1566). A DocuSign HTML-smuggling attachment scored 100/100. A clean newsletter scored 0.
- **Paid phish investigation.** 0.005 testnet FET, about half a US cent per email, completed the full Payment Protocol flow on Dorado. Enrichment returned live hits: VirusTotal 11/93 engines, Google Safe Browsing SOCIAL_ENGINEERING, OTX pulses, and the lookalike `paypa1[.]com` flagged by 9 VirusTotal engines and 7 OTX pulses.
- **Threat Intel.** A Tor exit IP returned VirusTotal 13/92 and AbuseIPDB 100%, live.
- **Paid ARTEX deep scan.** 0.1 testnet FET. Lead verified the payment and sent the `DeepScanRequest` over the mailbox. The worker started ARTEX with ASI:One as its LLM and approved ARTEX's target gate only for team-owned allowlisted hosts. The summary came back to the buyer's chat. ARTEX planned API-surface, header and input-handling tests, but it produced no findings within the demo window.

## Engineering for trust

- **Tribunal with code-enforced limits.** An Advocate and a Devil's Advocate argue in parallel, then a Judge rules UPHELD, DOWNGRADED or ESCALATED with a confidence score. It takes about 1.5 to 4 seconds. Code allows the verdict to move one level at most. A known-bad indicator or a deterministic "malicious" can never be argued down, which blocks prompt injection hidden in attacker-written emails and repos. The design follows multi-agent debate (Du et al., 2023) and LLM-as-a-judge (Zheng et al., 2023). On LLM failure or timeout, the deterministic verdict stands.
- **Hard safety limits.** OffSec acts only on an allowlist and only with the exact phrase `I am authorized to test this target`, and only passively. Vuln never clones, installs or executes. Patch writes only to an allowlist of connected repos. Indicators are defanged in replies.
- **Honest reporting.** Threat Intel names only providers it actually called. A provider without a key shows as "not configured", never as clean.
- **Credited open-source lineage.** Each skill names what it is modeled on: Vuln (GuardDog, Socket.dev, BeaverTail YARA, gitleaks), Phish (eml_analyzer, Sublime rules), Threat Intel (IntelOwl, Cortex, msticpy), OffSec (OWASP ZAP baseline, Mozilla Observatory, testssl, nuclei), Patch (Dependabot, Renovate, OSV-Scanner), Review (danger.js, reviewdog).
- **Tests.** 271 automated tests pass.

## Business model

Every agent has a per-task price in Dorado testnet FET, listed by the `pricing` command. Two paywalls are live today: the phish investigation at 0.005 FET per email and the ARTEX pentest at 0.1 FET per host. The rest are listed and free during judging: bulk intel at 0.001 FET per indicator, private-repo scans at 0.02, and a reviewed fix PR at 0.01.

Per-task pricing fits small companies. They have no seat licenses, no annual contract and no minimum spend. A five-person startup pays for the phishing email it is worried about today and the pentest it needs before a launch.

## What's next

- **Inbound email triage.** An MX webhook so Phish scores every incoming message automatically.
- **Continuous repo monitoring.** Vuln and Threat Intel watch connected repos and open a Patch PR when a new advisory lands.
- **ARTEX findings at scale.** Longer runs with stronger models on the on-prem worker, with findings routed into Patch and Review.

## Links

- Code: https://github.com/Apurvashelar/bluedesk
- Lead on Agentverse: https://agentverse.ai/agents/details/agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3/profile
- Vuln on Agentverse: https://agentverse.ai/agents/details/agent1qwvyduw8zgx62l98c02jkdtj2e4hhrdnn2t7enpjmmynq7q3cunesah76d5/profile
- Phish on Agentverse: https://agentverse.ai/agents/details/agent1qdqdh9w9v8ge3rhdccectwxs5kxezfharr26khsswack4na4qkp9jnvrh62/profile
- Threat Intel on Agentverse: https://agentverse.ai/agents/details/agent1qgksfppv3hc3rtynre2x2g59fvs5u425kysrs8x9jntrs9hqg3he5macrsf/profile
- Patch on Agentverse: https://agentverse.ai/agents/details/agent1qdxmfpnyl7chlz8l4k7z8ya4tuhelrpfukndux80y5m2qfg7uw7kgqr6wm4/profile
- Review on Agentverse: https://agentverse.ai/agents/details/agent1qfuksyk3gys8epzt43z2mt2aruvkmkxaya77qxyz4eqj72mdqqadgl93sj6/profile
- OffSec worker (ARTEX) on Agentverse: https://agentverse.ai/agents/details/agent1q2qpueudkvks2gpk6a06zrtn3gs5yze647m0drlqenyt08pd7cdyg5ty5rl/profile
- Remediation PR from the live audit: https://github.com/Apurvashelar/kyuto-prod/pull/1
- Demo video: [DEMO VIDEO]
- ASI:One chats: [ASI:One shared chats]
