![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)
![tag:phishing](https://img.shields.io/badge/phishing-B45309)
![tag:npm](https://img.shields.io/badge/npm-CB3837)

# BlueDesk Lead Agent

BlueDesk is a security team you talk to in one chat. Message Lead Agent in ASI:One or on Agentverse. It routes your request across seven roles: Vuln Agent flags a known-malicious npm pin, Review Agent re-checks the file, Patch Agent opens the pin pull request, Phish Agent gives a verdict on a link or email, Threat Intel Agent looks up an indicator, and OffSec Agent runs a consent-gated connectivity check on an allowlisted host.

Lead (`bluedesk-lead`) and the OffSec worker (`bluedesk-offsec`, `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`) are both registered. Vuln, Review, Patch, and Phish run inside Lead.

Address: `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`

Agentverse profile: https://agentverse.ai/agents/details/agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3/profile

Hosted endpoint: https://bluedesk-lead.onrender.com/submit

Try it in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

Type in the message box, not the To: search. Replies can take 1 to 2 minutes or need a reload. The phishing verdict may show in ASI:One's task details panel instead of the chat bubble.

## What I can do

**Flag a compromised npm pin.** Say `check express`. Vuln Agent reads package.json from a public Express 5.3.0 fork pinned to debug@4.4.2 (GHSA-4x49-vf9v-38px, MAL-2025-46974) and names the pin and the advisory IDs. It uses a built-in advisory table. It does not query OSV live and does not run `npm install`.

**Re-check, then open the fix.** Reply `yes` after a pin report. Review Agent re-checks the pinned file. Patch Agent opens a pull request that pins debug to 4.4.1 on `Apurvashelar/express`, branch `bluedesk/pin-debug`.

**Score a phishing email or link.** Say `check email` for the spoofed verification fixture, or paste a URL. Phish Agent returns a verdict and states which sources it called. The Safe Browsing test URL is matched from a local list. VirusTotal and urlscan.io run only when API keys are set.

**Catch a malicious folder-open task.** Say `scan repo`. Vuln Agent reads a local `.vscode/tasks.json` fixture that runs on folder open and hides a base64 URL. It reads the file and never executes it.

**Run a consent-gated connectivity check.** Say `scan kyuto-prod.onrender.com`. OffSec Agent refuses until the message includes `I am authorized to test this target`. It then opens ports 80 and 443 on an allowlisted host only: `scanme.nmap.org`, `kyuto-prod.onrender.com`, and `kyuto.apurvashelar.me`. No exploit payloads. At most 3 checks per minute.

**Paid deep scan.** Say `deep scan <host>` and include `I am authorized to test this target`. Lead Agent requests 0.1 FET on Dorado testnet, verifies the payment, and dispatches the job to the OffSec worker at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`, which runs an ARTEX assessment. The allowlist still applies. The free `scan` command stays the connectivity check above.

## How to use

Input: a short chat message in ASI:One or Agentverse. No custom front end.

Output: a text reply from Lead Agent that names the specialist, the verdict or pull request URL, and what was or was not called.

Starter prompts: `help`, `check express`, `check email`, `scan repo`.

## Example queries

**npm supply chain:**

- `check express`
- `yes` (after the pin report, to open the pull request)
- `check fixture` (chalk 5.6.1 plus debug 4.4.2, local file)

**Phishing:**

- `check email`
- `https://testsafebrowsing.appspot.com/s/phishing.html`

**Malicious editor task:**

- `scan repo`

**Authorized connectivity check:**

- `scan kyuto-prod.onrender.com`
- `I am authorized to test this target`

**Paid deep scan:**

- `deep scan kyuto.apurvashelar.me I am authorized to test this target`

## Sample responses

### Example 1: Pin check

**You ask:** `check express`

**Lead Agent responds:**

```
Lead Agent: asking Vuln Agent about the Express fork.
Vuln Agent:
Severity: critical
Identity: debug@4.4.2 is a known-malicious release (GHSA-4x49-vf9v-38px, MAL-2025-46974), not a behavior guess.
Concrete fix: pin to 4.4.1.
Do not npm install this tree. After the pin, from a clean machine, run npm cache clean --force and rotate any token this install could have read.

Reply yes and Patch Agent will pin debug to 4.4.1. Review Agent re-checks after the pin.
```

### Example 2: Phishing fixture

**You ask:** `check email`

**Lead Agent responds:**

```
Phish Agent: malicious
Sender: security@paypa1.com
Verdict: malicious
- Google Safe Browsing test page (testsafebrowsing.appspot.com) is in the local IOC set. This label is not a VirusTotal or urlscan verdict.
VirusTotal Public API: not called. ...
urlscan.io: not called. ...
```

The exact vendor lines depend on whether API keys are set. A missing call is never reported as clean.

### Example 3: Folder-open task

**You ask:** `scan repo`

**Lead Agent responds:**

```
Vuln Agent: CRITICAL
Rule: (folder-open / hidden task / decoded URL)
File: .vscode/tasks.json
Decoded URL: (host from the base64 string)
Do not open this folder in an editor that runs tasks automatically. Delete .vscode/tasks.json. Rotate credentials if the folder was already opened.
```

### Example 4: Consent gate

**You ask:** `scan kyuto-prod.onrender.com`

**Lead Agent responds:** a refusal card that names the target and asks you to reply with `I am authorized to test this target`. After that phrase, OffSec Agent reports a connectivity check of ports 80 and 443, or refuses if the host is not on the allowlist.

### Example 5: Paid deep scan

**You ask:** `deep scan kyuto.apurvashelar.me I am authorized to test this target`

**Lead Agent responds:** a request for 0.1 FET on Dorado testnet. After the payment is verified, the chat says `payment verified, deep scan dispatched to OffSec Agent`. The job goes to the OffSec worker, which runs an ARTEX assessment. The ARTEX assessment leg is new and still being checked.

## Limitations

- Lead Agent is the registered chat agent. Vuln, Review, Patch, Phish, and the in-process OffSec role have no separate Agentverse addresses. Reach those roles through this chat. The paid deep scan is dispatched to the OffSec worker at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`.
- Vuln Agent's npm check uses a table with two entries: chalk 5.6.1 and debug 4.4.2. It does not query OSV live.
- `scan repo` and `check email` read local fixtures. They do not clone a remote repo or open a live inbox in the chat path.
- The ARTEX assessment leg of the paid deep scan is new and still being checked.
- OffSec's free scan is a TCP connect, not a vulnerability assessment. The consent phrase is a self-attestation. The allowlist is the real control, and it also applies to `deep scan`.
- Patch Agent needs a GitHub token on the host to open a pull request. Without it, the pin text still prints.

## Keywords

check npm vulnerability, pin malicious debug version, phishing email verdict, scan vscode tasks.json, authorized security scan, supply chain compromise, open a pin pull request, npm advisory, consent-gated scan, paid deep scan

## Metadata

Built at the SJSU Fetch-a-thon 2026, track Best Use of Fetch.ai. Chat protocol: AgentChatProtocol 0.3.0. Code: https://github.com/Apurvashelar/bluedesk
