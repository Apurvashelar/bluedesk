![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:authorized-testing](https://img.shields.io/badge/authorized_testing-14532D)

# BlueDesk OffSec Agent

OffSec Agent runs authorized checks only. The free `scan` command is a connectivity check: TCP ports 80 and 443, allowlisted hosts, at most 3 checks per minute, and only after the exact phrase `I am authorized to test this target`. It sends no exploit payloads.

OffSec Agent is not registered on Agentverse today. The free scan runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## What I can do

**Refuse first.** If you say `scan kyuto-prod.onrender.com` without the consent phrase, OffSec Agent returns a card that names the target, the allowlist, and the exact sentence to reply with. A host that is not on the allowlist never gets a socket, even with the phrase.

**Run the free connectivity check.** After consent, it connects to ports 80 and 443 on `scanme.nmap.org`, `kyuto-prod.onrender.com`, or `kyuto.apurvashelar.me`. The owner-owned repo name `Apurvashelar/kyuto-prod` is acknowledged with no socket. Rate limit: 3 checks per minute, with a 30-second gap.

**Paid deep scan, coming.** A later path will take `deep scan <host>` plus the same consent phrase. Lead Agent will send a payment request in FET on Dorado testnet, verify the payment, and dispatch a new OffSec worker running next to ARTEX for a full ARTEX autonomous pentest. The allowlist still applies. This is being built. It is not available and not verified. Do not demo it as a working scan.

## How to use

Input, through Lead Agent: `scan <host>`, then `I am authorized to test this target`. Both can be in one message.

Output: a refusal card, or a report that starts with `OffSec Agent:`, the status, a connectivity summary, and the authorized-testing disclaimer.

## Example queries

- `scan kyuto-prod.onrender.com`
- `I am authorized to test this target`
- `scan scanme.nmap.org` then the consent phrase
- Coming, not available: `deep scan kyuto-prod.onrender.com` plus the consent phrase

## Sample responses

### Example 1: Consent gate

**You ask Lead:** `scan kyuto-prod.onrender.com`

**OffSec Agent reports:** authorized testing only, the target, the allowlist, and a request to reply with `I am authorized to test this target`.

### Example 2: Allowed connectivity check

**You ask Lead:** `I am authorized to test this target` after naming an allowlisted host

**OffSec Agent reports:** `completed`, connectivity check only, evidence that ports 80 and 443 were probed, and a note that nuclei and ZAP were not run.

### Example 3: Off the allowlist

**You ask Lead:** `scan example.com` plus the consent phrase

**OffSec Agent reports:** refused. The host is not on the allowlist. No connection was opened.

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- The consent phrase is a self-attestation. The allowlist is the real control.
- The free scan is not a pentest. The ARTEX worker path is coming and unverified.
- The live `deep scan` command in today's Lead code still opens an older Phish payment notice. Do not treat that notice as the ARTEX flow.

## Keywords

authorized security scan, consent-gated scan, allowlisted host, connectivity check, I am authorized to test this target

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Authorized testing only. Code: https://github.com/Apurvashelar/bluedesk
