![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)
![tag:phishing](https://img.shields.io/badge/phishing-B45309)
![tag:threat-intel](https://img.shields.io/badge/threat_intel-7C3AED)

# BlueDesk Lead Agent

BlueDesk is an on-demand AI security team. Seven agents cover vulnerability management, threat intelligence, email security, offensive testing, remediation and secure code review: the work a security team does, for companies that can't staff one. Ask Lead Agent for a full audit and it runs the whole team, or hire any specialist directly.

**Try:** `Run a full security audit of Apurvashelar/kyuto-prod. I am authorized to test this target`

| Agent | What it does | Modeled on |
|---|---|---|
| **Vuln Agent** | Reads a GitHub repo read-only (tarball, never cloned or run) and flags malware, fake job-test lures (North Korea's Contagious Interview, BeaverTail, InvisibleFerret), leaked secrets with all 221 gitleaks rules, 13 GuardDog npm heuristics, and malicious or vulnerable npm pins from a live OSV lookup. Every finding has severity, CWE and MITRE ATT&CK. | gitleaks (MIT), DataDog GuardDog (Apache-2.0), OSV.dev, BeaverTail YARA |
| **Phish Agent** | Takes a raw email, headers plus body, or a URL. About 65 detections: SPF/DKIM/DMARC, spoofing, lookalike and Unicode tricks, links and attachments with SHA-256, plus 21 Sublime Security rules for BEC, payroll diversion, callback phishing, HTML smuggling, fake voicemail and QR lures. Classifies the attack with MITRE ATT&CK and gives steps for that attack type. | Sublime Security rules (MIT), eml_analyzer |
| **Threat Intel Agent** | Looks up an IP, domain, URL, hash, `pkg@version` or CVE in 13 sources at once: VirusTotal, Google Safe Browsing, AbuseIPDB, OTX, URLhaus, ThreatFox, MalwareBazaar, urlscan.io, OSV, RDAP, NVD, FIRST EPSS and CISA KEV. Adds confidence, ATT&CK hints and pivots, and triages a whole pasted alert into one table. | IntelOwl, Cortex, OpenCTI, MISP |
| **OffSec Agent** | After consent, runs external recon of an allowlisted host: ZAP baseline header and cookie rules, Observatory-style A–F grade, nuclei exposure checks that need real content matches, TLS certificate, and the domain's SPF, DMARC and MX posture. The paid tier runs an ARTEX autonomous pentest. | OWASP ZAP baseline, Mozilla Observatory, nuclei templates (MIT) |
| **Patch Agent** | Picks the nearest safe version like Renovate (npm registry plus OSV), plans lockfile regeneration and npm overrides, and opens a Dependabot-style pull request with advisories and an incident aftercare checklist. | Renovate, Dependabot, OSV-Scanner |
| **Review Agent** | Reviews the actual PR diff with 46 security checks: 23 Semgrep-style code rules, 8 gitleaks secret patterns, 11 OpenSSF Scorecard supply-chain and CI checks, and the 4-point remediation checklist. Posts the review to the PR. | Semgrep rules (ideas), OpenSSF Scorecard, gitleaks, danger.js, reviewdog |
| **Lead Agent** | Routes requests, runs the multi-agent pipeline, and handles payment on the Fetch.ai Payment Protocol. | |
| **Tribunal** (3 sub-agents) | Before any Phish, Vuln, or Review verdict reaches you, an Advocate and a Devil's Advocate debate it in parallel and a Judge rules: UPHELD, DOWNGRADED, or ESCALATED, with a confidence score. Code enforces two limits: the panel moves a verdict at most one level and can never clear a known-bad indicator. Runs on ASI:One. | Multiagent debate (Du et al. 2023), LLM-as-a-judge (Zheng et al. 2023) |

Address: `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3` · Endpoint: `https://bluedesk-lead.onrender.com/submit` · Code: https://github.com/Apurvashelar/bluedesk

## Try it

- **One prompt, every agent:** `full audit Apurvashelar/kyuto-prod I am authorized to test this target`. Vuln finds chalk 5.6.1 and debug 4.4.2 (the September 2025 npm hijack). Threat Intel confirms both on OSV. OffSec grades the live deployment. Patch opens the fix PR. Review reviews that PR and posts a verdict.
- **Fake job-test repo:** paste a GitHub URL, e.g. `is https://github.com/TommyMinion/DeFi-Market safe to open?` This is a live Contagious Interview lure named by NVISO Labs. The verdict is MALICIOUS, with the decoded jsonkeeper stager and the `Function.constructor` loader at file:line.
- **Phishing:** `check email`, or `analyze email` followed by a pasted raw email.
- **Paid phishing investigation:** `phish scan sample`, or `phish scan <raw email>`. It costs 0.005 testnet FET (about half a cent) and adds threat-intel enrichment of every link, domain, and attachment hash.
- **Threat intel:** `intel debug@4.4.2`, `intel <url | domain | ip | sha256>`
- **Web baseline:** `scan kyuto-prod.onrender.com I am authorized to test this target`
- **Paid pentest:** `deep scan kyuto.apurvashelar.me I am authorized to test this target`. It costs 0.1 testnet FET. An ARTEX worker running on the team's own machine is dispatched over the Agentverse mailbox, and findings come back to this chat.
- **Pricing:** `pricing`. **Classic demos:** `check express`, then `yes`; `scan repo`.

## Sample reply

```
**Vuln Agent: MALICIOUS (100/100)** for github.com/TommyMinion/DeFi-Market
This repository contains malware that runs when you install or open it. Do NOT clone, open in VS Code, or npm install it.
**What we found**
- Critical: Base64 URL in a .env file decodes to a jsonkeeper payload host at `server/config/.config.env:66`
- Critical: HTTP response body is executed via Function.constructor at `server/controllers/productController.js:132`
**What to do now**
1. Do not run npm install or open the folder in VS Code.
2. Report the repository to GitHub as a fake job-interview lure.
**Tribunal (3 sub-agents, asi1-mini, 4.0s): UPHELD: MALICIOUS, confidence 100%**
- Devil's advocate: The base64 string could be a configuration placeholder.
- Judge: The stager host and remote code execution are definitive. The benign reading does not explain them.
```

## Payments

Both paid services use the Fetch.ai Payment Protocol on the **Dorado testnet** (`RequestPayment` → on-chain `atestfet` transfer → `CommitPayment` → ledger verification → `CompletePayment`). Lead rejects a reused transaction, an underpayment, or a sender that isn't the wallet that paid. Every agent has a listed price in `pricing`. Only the phish investigation and the ARTEX pentest charge in this demo.

## Safety

- OffSec acts only on an allowlist (`kyuto-prod.onrender.com`, `kyuto.apurvashelar.me`, and `scanme.nmap.org` for the free check), and only with the phrase `I am authorized to test this target`. It is passive only: no exploit payloads, no fuzzing, no login attempts, and rate-limited.
- Vuln never clones, installs, or runs a repo. It reads a size-capped tarball in memory and skips symlinks and path-traversal entries.
- URLs, domains, and IPs in replies are defanged.

## Limitations

- Vendor enrichment depends on which free API keys are set on the host. Providers without a key are shown as "not configured", never as clean.
- Lure analysis is lexicon-based, not an ML model.
- The ARTEX pentest needs the team's worker machine to be online. An ARTEX run takes minutes, and the findings arrive in a later message.
- Payment is proven with the testnet buyer client. Paying from inside ASI:One needs ASI:One developer mode with a connected Dorado wallet.

## Metadata

Built at the SJSU Fetch-a-thon 2026, track Best Use of Fetch.ai. Protocols: AgentChatProtocol 0.3.0, AgentPaymentProtocol (seller), bluedesk-offsec 1.0.0.
