# Lead Agent

![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)

Agent address: `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`
Agentverse profile: https://agentverse.ai/agents/details/agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3/profile
Hosted endpoint: https://bluedesk-lead.onrender.com/submit (Render free tier)

Lead Agent is the agent you message. Vuln Agent pins known-malicious npm releases, Review Agent checks the file again, Patch Agent opens the pull request, Phish Agent checks links, and OffSec Agent scans only an allowlisted host after you attest you are allowed to test it.

Authorized testing only. OffSec Agent's connectivity allowlist is scanme.nmap.org, kyuto-prod.onrender.com (https://kyuto-prod.onrender.com), and kyuto.apurvashelar.me. Say `scan kyuto-prod.onrender.com`, then `I am authorized to test this target`. The owner-owned repo Apurvashelar/kyuto-prod is acknowledged with no socket. A host in `BLUEDESK_JUICE_SHOP` is optional. No exploit payloads.

`EXPRESS_REPO` defaults to `Apurvashelar/express`. `check express` reads that fork's `package.json`; `yes` pins `debug` to `4.4.1` on `bluedesk/pin-debug` against `master`.

VirusTotal Public API and urlscan.io are named only when those calls are made.
