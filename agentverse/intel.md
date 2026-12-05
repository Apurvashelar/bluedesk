![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)

# BlueDesk Threat Intel Agent

Threat Intel Agent looks up one indicator: an npm `package@version`, a URL, a domain, an IPv4 address, or a sha256. It lists advisory ids when OSV has them, and it matches URLs and domains against BlueDesk's local IOC set. Every URL, domain, and IP in the reply is defanged.

Threat Intel Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## What I can do

**Look up an npm version.** Say `intel debug@4.4.2`. Threat Intel Agent queries OSV (`POST https://api.osv.dev/v1/query`, ecosystem npm, 5 second timeout) and lists MAL- and GHSA- ids plus the summary. If that call fails, it uses the same local known-bad table as Vuln Agent and labels the line `source: local`.

**Match a URL, domain, IP, or hash.** The local IOC set is the one Phish Agent already uses, plus the stager hosts already in the repo (jsonkeeper, pastebin, and raw gists). A hit is `known-bad`. Anything else is `no match`.

**Defang the indicator.** The reply writes `hxxp` and `[.]` so the chat does not contain a live URL or IP.

## How to use

Input, through Lead Agent: `intel <ioc>` or `threat intel <ioc>`.

Output: a report that starts with `Threat Intel Agent:`, then `verdict: known-bad` or `verdict: no match`, the ids and summary for an npm hit, and `source: osv` or `source: local`.

## Example queries

- `intel debug@4.4.2`
- `intel chalk@5.6.1`
- `threat intel hxxp://testsafebrowsing.appspot.com/s/phishing.html`
- `intel unknown.example`

## Sample responses

### Example 1: npm pin

**You ask Lead:** `intel debug@4.4.2`

**Threat Intel Agent reports:**

```
Threat Intel Agent: debug@4.4.2
verdict: known-bad
ids: MAL-2025-46974, GHSA-4x49-vf9v-38px
summary: Malicious code in debug.
source: osv
```

The id order and summary text come from OSV. A failed request uses the local table and says `source: local`.

### Example 2: Known-bad URL

**You ask Lead:** `intel hxxp://testsafebrowsing.appspot.com/s/phishing.html`

**Threat Intel Agent reports:** `verdict: known-bad`, `source: local`, and the indicator with `hxxp` and `[.]`.

### Example 3: No match

**You ask Lead:** `intel unknown.example`

**Threat Intel Agent reports:** `verdict: no match`, `source: local`.

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- The local IOC set is small. A miss is `no match`, not a clean verdict from a vendor.
- OSV is queried only for `package@version`. URL, domain, IP, and hash checks do not leave the machine.
- This is a lookup, not a scan and not a takedown.

## Keywords

threat intel, IOC lookup, OSV advisory, defang URL, known-bad domain, npm package version

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
