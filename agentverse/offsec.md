![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:authorized-testing](https://img.shields.io/badge/authorized_testing-14532D)

# BlueDesk OffSec Agent

OffSec Agent runs authorized checks only. The free `scan` command is a connectivity check: TCP ports 80 and 443, allowlisted hosts, at most 3 checks per minute, and only after the exact phrase `I am authorized to test this target`. It sends no exploit payloads.

The free scan runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`. The paid deep scan is dispatched to the OffSec worker, a mailbox agent at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## What I can do

**Refuse first.** If you say `scan kyuto-prod.onrender.com` without the consent phrase, OffSec Agent returns a card that names the target, the allowlist, and the exact sentence to reply with. A host that is not on the allowlist never gets a socket, even with the phrase.

**Run the free connectivity check.** After consent, it connects to ports 80 and 443 on `scanme.nmap.org`, `kyuto-prod.onrender.com`, or `kyuto.apurvashelar.me`. The owner-owned repo name `Apurvashelar/kyuto-prod` is acknowledged with no socket. Rate limit: 3 checks per minute, with a 30-second gap.

**Paid deep scan.** Say `deep scan <host>` and include `I am authorized to test this target`. Lead Agent requests 0.1 FET on Dorado testnet, verifies the payment, and dispatches the job to the OffSec worker at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`, which runs an ARTEX assessment. The allowlist still applies. The ARTEX assessment leg is new and still being checked.

## How to use

Input, through Lead Agent: `scan <host>`, then `I am authorized to test this target`, for the free connectivity check. Both can be in one message. For the paid path, send `deep scan <host>` plus the same consent phrase, then complete the 0.1 FET payment on Dorado testnet.

Output: a refusal card, a connectivity report that starts with `OffSec Agent:`, or, after a verified payment, `payment verified, deep scan dispatched to OffSec Agent`.

## Example queries

- `scan kyuto-prod.onrender.com`
- `I am authorized to test this target`
- `scan scanme.nmap.org` then the consent phrase
- `deep scan kyuto.apurvashelar.me I am authorized to test this target`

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

### Example 4: Paid deep scan

**You ask Lead:** `deep scan kyuto.apurvashelar.me I am authorized to test this target`

**Lead Agent responds:** a request for 0.1 FET on Dorado testnet, then `payment verified, deep scan dispatched to OffSec Agent`. The OffSec worker runs an ARTEX assessment. That assessment leg is new and still being checked.

## Limitations

- The free scan is not a separately registered agent. Reach it through BlueDesk Lead. The paid path is dispatched to the OffSec worker at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`.
- The consent phrase is a self-attestation. The allowlist is the real control, and it also applies to `deep scan`.
- The free scan is a TCP connect, not a pentest.
- The ARTEX assessment leg of the paid deep scan is new and still being checked.

## Keywords

authorized security scan, consent-gated scan, allowlisted host, connectivity check, paid deep scan

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Authorized testing only. Code: https://github.com/Apurvashelar/bluedesk
