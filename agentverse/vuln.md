![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)
![tag:npm](https://img.shields.io/badge/npm-CB3837)

# BlueDesk Vuln Agent

Vuln Agent checks a GitHub repo before you run it. Paste a repo URL and it downloads the tarball into memory (read-only), scans every text file, and tells you if the repo is a fake "coding test" lure, like the North Korean **Contagious Interview / DEV#POPPER** campaign (BeaverTail, InvisibleFerret, OtterCookie). It also audits npm dependencies against the local hijack table and OSV. It never clones, installs, or executes anything.

Vuln Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent: `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

## What I can do

**Scan a GitHub repo for a DPRK interview lure.** For each finding the report gives `file:line`, a redacted snippet with defanged URLs, the rule source, and the MITRE ATT&CK ID. The rules include:
- VS Code `tasks.json` with `runOn: folderOpen` that is hidden or uses inline `node -e`
- base64 C2 URLs in `.env` files (critical when they point at JSON Keeper or npoint)
- `atob(process.env.X)` endpoint decoding
- remote code loaders: `axios.get(...).then(r => new Function('require', r.data.cookie)(require))` and `new (Function.constructor)('require', s)`
- `{ ...process.env }` exfiltration
- BeaverTail strings `/pdown`, `.npl`, `p.zi`, `/keys`, including hex-escaped ones
- code hidden past a wall of whitespace, javascript-obfuscator signatures, high-entropy strings, and minified source
- JS disguised as fonts or images
- install-script hooks
- git, tarball, and typosquat dependencies
- lockfiles that resolve outside the registry
- hard-coded secrets

**Audit npm dependencies.** Every exact pin in every `package.json` is checked against the local advisory table (chalk 5.6.1 → pin 5.6.0; debug 4.4.2 → pin 4.4.1) and OSV `querybatch`, live with a 6 s timeout. With `BLUEDESK_OFFLINE=1`, only the local table is used.

## How to use

Through Lead: `scan repo https://github.com/owner/repo`, `owner/repo`, `.../tree/branch`, or `git@github.com:owner/repo.git`.

Output starts with `Vuln Agent: MALICIOUS|SUSPICIOUS|CLEAN (score N/100) — github.com/owner/repo`. Next come a bold verdict, the findings grouped by severity, the dependency audit, and remediation steps.

## Sample response (live, a lure NVISO lists in its Nov 2025 report)

```
Vuln Agent: MALICIOUS (score 100/100) — github.com/TommyMinion/DeFi-Market
**Do NOT clone, open in VS Code, or npm install this repository.**
CRITICAL
- Base64-encoded URL in a .env file pointing at payload host jsonkeeper.com — server/config/.config.env:66
  `DEV_API_KEY=<base64> decodes to hxxps://jsonkeeper[.]com/b/6OCFY`
- Remote code loader: HTTP response body is executed — server/controllers/productController.js:132
  `const handler = new (Function.constructor)('require',s);`
...
Remediation: report to GitHub abuse; if opened, rotate credentials from a clean device,
check ~/.npl, ~/.n2/, ~/p.zi, and treat browser wallets as stolen.
```

## Limitations

- Static analysis only: no sandbox or dynamic run. A clean result is not a guarantee.
- Very large repos (over 40 MB, 4,000 files, or 1 MB per file) are only partly scanned.
- OSV results carry no fix version. Fixes come from the local table or the advisory link.

## Credits

Rules are ported from public work, not invented here:
- [DataDog GuardDog](https://github.com/DataDog/guarddog) npm heuristics
- [Socket.dev](https://socket.dev) alert categories
- published BeaverTail and InvisibleFerret YARA strings and IOCs (Unit 42, eSentire, NVISO, Silent Push)
- [gitleaks](https://github.com/gitleaks/gitleaks) secret patterns
- MITRE ATT&CK technique IDs

## Keywords

contagious interview, fake job interview repo, beavertail, invisibleferret, dprk lazarus, vscode tasks folderOpen, npm supply chain, malicious package, osv, guarddog, scan github repo

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
