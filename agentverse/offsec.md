![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:authorized-testing](https://img.shields.io/badge/authorized_testing-14532D)

# BlueDesk OffSec Agent

OffSec Agent runs authorized checks only. The free `scan` command is a passive, OWASP ZAP baseline-style web assessment of an allowlisted host, at most 3 checks per minute, and only after the exact phrase `I am authorized to test this target`. It uses plain HEAD/GET requests, sends no exploit payloads, does no fuzzing, and never tries to log in.

The free scan runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`. The paid deep scan is dispatched to the OffSec worker, a mailbox agent at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## What I can do

**Refuse first.** If you say `scan kyuto-prod.onrender.com` without the consent phrase, OffSec Agent returns a card that names the target, the allowlist, and the exact sentence to reply with. A host that is not on the allowlist never gets a socket, even with the phrase.

**Run the free passive baseline.** After consent, on `kyuto-prod.onrender.com` or `kyuto.apurvashelar.me`, it checks:

1. TCP reachability on ports 80 and 443.
2. TLS: negotiated protocol and cipher, certificate subject, issuer, SAN match, days to expiry (flagged under 21), self-signed, and the HTTP to HTTPS redirect.
3. Security headers on `/` (following up to 3 same-host redirects): HSTS (max-age, includeSubDomains), CSP (`unsafe-inline`, `unsafe-eval`), X-Frame-Options or frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP/CORP, `Server`/`X-Powered-By`/`X-AspNet-Version` leaks, CORS `*` with credentials, and cookie Secure/HttpOnly/SameSite.
4. Safe exposure probes, HEAD first and one GET only on 200: `/.git/HEAD`, `/.env`, `/.DS_Store`, `/server-status`, `/actuator/health`, `/swagger.json`, `/openapi.json`, `/api-docs`, `/package.json`, `/config.json`, `/robots.txt`, `/.well-known/security.txt`, `/sitemap.xml`. A path is flagged only when the content is plausible (for example `.git/HEAD` starts with `ref:`), and secret values are always redacted.
5. A grade from A+ to F on a Mozilla HTTP Observatory-style points system.

Every finding has an id, severity, evidence, a fix, an OWASP Top 10 2021 category, a CWE, and the rule it is modeled on. At most 20 requests, about 5 per second, 15 seconds total. On `scanme.nmap.org` it stops at TCP, TLS, and a header GET of `/`. The owner-owned repo name `Apurvashelar/kyuto-prod` is acknowledged with no socket. Rate limit: 3 checks per minute, with a 30-second gap.

Credits: the rules are modeled on OWASP ZAP passive scan rules (10035, 10038, 10055, 10020, 10021, 10036, 10037, 10061, 10063, 10098, 10010, 10011, 10054, 90004, 40034), Mozilla HTTP Observatory scoring, testssl.sh and sslyze basic TLS checks, and nuclei `http/misconfiguration` and `http/exposures` info templates. It is a pure-Python re-implementation of those ideas, not those tools.

**Paid deep scan.** Say `deep scan <host>` and include `I am authorized to test this target`. Lead Agent requests 0.1 FET on Dorado testnet, verifies the payment, and dispatches the job to the OffSec worker at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`, which runs an ARTEX assessment. The allowlist still applies, and `scanme.nmap.org` is not accepted for deep scan. The findings summary lists each title with its severity and the ARTEX status. If the report window ends with no findings, it says so plainly: no findings yet, the task is still running, ask `scan status` later.

## How to use

Input, through Lead Agent: `scan <host>`, then `I am authorized to test this target`, for the free passive baseline. Both can be in one message. For the paid path, send `deep scan <host>` plus the same consent phrase, then complete the 0.1 FET payment on Dorado testnet.

Output: a refusal card, a baseline report that starts with `OffSec Agent: grade B (7 findings: ...) — host`, or, after a verified payment, `payment verified, deep scan dispatched to OffSec Agent`.

## Example queries

- `scan kyuto-prod.onrender.com`
- `I am authorized to test this target`
- `scan scanme.nmap.org` then the consent phrase
- `deep scan kyuto.apurvashelar.me I am authorized to test this target`

## Sample responses

### Example 1: Consent gate

**You ask Lead:** `scan kyuto-prod.onrender.com`

**OffSec Agent reports:** authorized testing only, the target, the allowlist, and a request to reply with `I am authorized to test this target`.

### Example 2: Allowed passive baseline

**You ask Lead:** `I am authorized to test this target` after naming an allowlisted host

**OffSec Agent reports:** `OffSec Agent: grade D (9 findings: 0 critical, 0 high, 3 medium, 3 low, 3 info) — kyuto.apurvashelar.me`, then the TLS line and each finding with its fix, OWASP 2021 category, CWE, and source rule (for example `ZAP passive rule 10035 Strict-Transport-Security`).

### Example 3: Off the allowlist

**You ask Lead:** `scan example.com` plus the consent phrase

**OffSec Agent reports:** refused. The host is not on the allowlist. No connection was opened.

### Example 4: Paid deep scan

**You ask Lead:** `deep scan kyuto.apurvashelar.me I am authorized to test this target`

**Lead Agent responds:** a request for 0.1 FET on Dorado testnet, then `payment verified, deep scan dispatched to OffSec Agent`. The OffSec worker runs an ARTEX assessment. That assessment leg is new and still being checked.

## Limitations

- The free scan is not a separately registered agent. Reach it through BlueDesk Lead. The paid path is dispatched to the OffSec worker at `agent1q2la8gcxfw5d3q8zq78es7fxvysuxwanyukugqcgqxs4kdy9scl3zlkd892`.
- The consent phrase is a self-attestation. The allowlist is the real control, and it also applies to `deep scan`.
- The free scan is a passive baseline, not a pentest. It cannot find logic flaws, injection, or auth bugs.
- The ARTEX assessment leg of the paid deep scan is new and still being checked.

## Keywords

authorized security scan, consent-gated scan, allowlisted host, ZAP baseline, security headers, TLS check, Observatory grade, paid deep scan

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Authorized testing only. Code: https://github.com/Apurvashelar/bluedesk
