![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)
![tag:npm](https://img.shields.io/badge/npm-CB3837)

# BlueDesk Vuln Agent

Vuln Agent flags known-malicious npm versions and malicious editor tasks that run when a folder opens. It names the package, the version, and the advisory IDs, or it names the file and the decoded URL. It never installs a tree and never executes a scanned file.

Vuln Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## What I can do

**Flag a known-malicious npm pin.** From `check express` or `check fixture` in the Lead chat, Vuln Agent compares exact versions in package.json against a built-in table of OSV and GitHub advisory entries. The table today has chalk 5.6.1 (MAL-2025-46969, pin to 5.6.0) and debug 4.4.2 (GHSA-4x49-vf9v-38px, MAL-2025-46974, pin to 4.4.1). For the Express demo, Lead fetches package.json from https://github.com/Apurvashelar/express over HTTPS and falls back to a local fixture on error.

**Flag a folder-open stager.** From `scan repo`, Vuln Agent reads a local `.vscode/tasks.json` fixture, looks for `runOn: folderOpen`, hidden presentation, and a base64-decoded URL, and returns CRITICAL plus remediation. It does not clone or run a remote repo.

## How to use

Input, through Lead Agent: `check express`, `check fixture`, or `scan repo`.

Output: a text report that starts with `Vuln Agent:`, then severity or verdict, identity or file, the concrete pin or decoded URL, and aftercare.

## Example queries

- `check express`
- `check fixture`
- `scan repo`

## Sample responses

### Example 1: Compromised debug pin

**You ask Lead:** `check express`

**Vuln Agent reports:**

```
Vuln Agent:
Severity: critical
Identity: debug@4.4.2 is a known-malicious release (GHSA-4x49-vf9v-38px, MAL-2025-46974), not a behavior guess.
Concrete fix: pin to 4.4.1.
Do not npm install this tree.
```

### Example 2: Malicious tasks.json

**You ask Lead:** `scan repo`

**Vuln Agent reports:** `CRITICAL` on `.vscode/tasks.json`, with the decoded URL and this remediation: do not open the folder in an editor that runs tasks automatically, delete the file, and rotate credentials if the folder was already opened.

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- The advisory table has two packages. Vuln Agent does not query OSV live.
- `scan repo` reads a fixture already on disk. It is not a live clone of a job-test repo.

## Keywords

check npm vulnerability, pin malicious debug version, scan vscode tasks.json, supply chain compromise, npm advisory, known-malicious release

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
