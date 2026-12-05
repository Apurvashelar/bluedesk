# Lead Agent

Lead Agent is the agent you message. Vuln Agent pins known-malicious npm releases, Review Agent checks the file again, Patch Agent opens the pull request, Phish Agent checks links, and OffSec Agent scans only an allowlisted host after you attest you are allowed to test it.

Authorized testing only. OffSec Agent's connectivity allowlist is scanme.nmap.org, kyuto-prod.onrender.com (https://kyuto-prod.onrender.com), and kyuto.apurvashelar.me. Say `scan kyuto-prod.onrender.com`, then `I am authorized to test this target`. The owner-owned repo Apurvashelar/kyuto-prod is acknowledged with no socket. A host in `BLUEDESK_JUICE_SHOP` is optional. No exploit payloads.

`EXPRESS_REPO` defaults to `Apurvashelar/express`. `check express` reads that fork's `package.json`; `yes` pins `debug` to `4.4.1` on `bluedesk/pin-debug` against `master`.

VirusTotal Public API and urlscan.io are named only when those calls are made.
