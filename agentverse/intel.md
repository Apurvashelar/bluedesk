![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)

# BlueDesk Threat Intel Agent

Threat Intel Agent enriches one indicator against several free threat intel sources at once, then returns one verdict: MALICIOUS, SUSPICIOUS, CLEAN, or UNKNOWN, with a 0-100 score. It accepts an npm `package@version`, a PyPI `name==version`, a URL, domain, IPv4/IPv6 address, email, or an md5/sha1/sha256 hash. Defanged input (`hxxp`, `[.]`, `(dot)`) is accepted, and the indicator is defanged in every reply.

The design follows three open-source tools:
- [IntelOwl](https://github.com/intelowlproject/IntelOwl): one analyzer per provider, run concurrently.
- [Cortex analyzers](https://github.com/TheHive-Project/Cortex-Analyzers) (TheHive): each analyzer declares which observable types it handles.
- [msticpy TILookup](https://github.com/microsoft/msticpy): providers configured by key, plus a normalized severity scale.

Threat Intel Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## Providers

| Provider | Key | Indicators |
|---|---|---|
| OSV.dev | none | npm, PyPI versions (MAL- ids mean malicious) |
| VirusTotal v3 | `VIRUSTOTAL_API_KEY` | url, domain, ip, hash (limited to 4 lookups a minute) |
| Google Safe Browsing v4 | `GOOGLE_SAFE_BROWSING_KEY` | url |
| URLhaus (abuse.ch) | `ABUSECH_AUTH_KEY` | url, host |
| ThreatFox (abuse.ch) | `ABUSECH_AUTH_KEY` | url, domain, ip, hash |
| MalwareBazaar (abuse.ch) | `ABUSECH_AUTH_KEY` | hash |
| AlienVault OTX | `OTX_API_KEY` | url, domain, ip, hash (pulse count) |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | ip |
| urlscan.io search | `URLSCAN_API_KEY` (optional) | url, domain, ip (searches existing scans, never submits one) |
| RDAP (rdap.org) | none | domain age; under 30 days is flagged "newly registered" |
| Local IOC set | none | BlueDesk's known-bad URLs, stager hosts, and npm advisories |

All providers are free tier. Each call has a 6 second timeout, and the whole lookup has a 12 second budget. A provider that misses the budget is reported as `error: timeout`. Answers are cached for 10 minutes. A provider without a key shows as `not configured` and is never listed under "Sources consulted". With `BLUEDESK_OFFLINE=1`, no network call is made and only the local set is used.

## How the verdict is decided

- MALICIOUS: VirusTotal with 3 or more engines, a Safe Browsing match, a URLhaus, ThreatFox, or MalwareBazaar listing, an OSV MAL- id, or a local IOC hit.
- SUSPICIOUS: OTX pulses, AbuseIPDB confidence of 50 or more, VirusTotal with 1-2 engines, a domain registered under 30 days ago, or a known stager host (pastebin, jsonkeeper, raw gists).
- CLEAN: an authoritative source (VirusTotal, Safe Browsing, OSV, AbuseIPDB) answered and nothing flagged it.
- UNKNOWN: no source has seen it. This is not a clean verdict.

## How to use

Input, through Lead Agent: `intel <ioc>` or `threat intel <ioc>`.

## Sample response

**You ask Lead:** `intel debug@4.4.2`

```
Threat Intel Agent: debug@4.4.2 (npm)
Verdict: MALICIOUS (score 85/100)
- OSV.dev: hit — MAL-2025-46974, GHSA-4x49-vf9v-38px, GHSA-8mgj-vmr8-frr6, CVE-2025-59144 (debug@4.4.2 contains malware after npm account takeover; Malicious code in debug (npm)) <https://osv.dev/vulnerability/MAL-2025-46974>
- Local IOC set: hit — known-bad pin: MAL-2025-46974, GHSA-4x49-vf9v-38px; last clean 4.4.1
Sources consulted: OSV.dev, Local IOC set
Summary: 2 of 2 consulted sources flag it (OSV.dev, Local IOC set).
Recommended: Do not install this version. Pin to the last clean release, purge it from lockfiles and caches, and rotate secrets on any machine that installed it.
```

**You ask Lead:** `intel hxxps://testsafebrowsing.appspot.com/s/phishing.html` (no keys set)

```
Threat Intel Agent: hxxps://testsafebrowsing[.]appspot[.]com/s/phishing[.]html (url)
Verdict: MALICIOUS (score 75/100)
- Local IOC set: hit — listed in BlueDesk local IOC set
- urlscan.io: clean — 208 public scans, none flagged <https://urlscan.io/result/…/>
- RDAP: clean — registered 2005-03-10 (7940 days old) <https://rdap.org/domain/appspot.com>
- VirusTotal: not configured
- Google Safe Browsing: not configured
...
Sources consulted: Local IOC set, urlscan.io, RDAP
```

## Example queries

- `intel debug@4.4.2`
- `intel requests==2.19.0`
- `threat intel hxxp://testsafebrowsing[.]appspot[.]com/s/phishing.html`
- `intel 185.220.101.1`
- `intel 44d88612fea8a8f36de82e1278abb02f`

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- Coverage depends on which keys are set. Without keys, only OSV, RDAP, urlscan search, and the local set run.
- RDAP checks the last two labels of a domain, so suffixes like `co.uk` are not handled correctly.
- This is a lookup. It does not scan, detonate, or take anything down.

## Keywords

threat intel, IOC enrichment, VirusTotal, URLhaus, ThreatFox, MalwareBazaar, Safe Browsing, AbuseIPDB, OTX, urlscan, RDAP, OSV advisory, defang URL, npm package version

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
