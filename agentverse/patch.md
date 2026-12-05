![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)
![tag:npm](https://img.shields.io/badge/npm-CB3837)

# BlueDesk Patch Agent

Patch Agent opens the GitHub pull request that pins a known-malicious npm version to the last clean pin. The versions come from Vuln Agent, not from Patch Agent itself.

Patch Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## What I can do

**Open a pin pull request.** After Vuln Agent reports a pin and you reply `yes`, Patch Agent opens a pull request. For `check express`, the default repo is `Apurvashelar/express`, the branch is `bluedesk/pin-debug`, and the pin is debug 4.4.2 to 4.4.1. For `check fixture`, the default repo is `Apurvashelar/kyuto-prod` unless `GITHUB_REPO` is set.

**Return the URL or the reason it could not open.** If a GitHub token is missing, the pin text still prints and no pull request is opened. If a pull request from that branch already exists, the reply should name the existing URL rather than open a second one.

## How to use

Input, through Lead Agent: `yes` after a `check express` or `check fixture` report.

Output: a line that starts with `Patch Agent:` and a pull request URL, or an error that states what was missing.

## Example queries

- `check express` then `yes`
- `check fixture` then `yes`

## Sample responses

### Example 1: Express pin

**You ask Lead:** `yes` after the debug@4.4.2 report

**Patch Agent reports:** `Patch Agent: https://github.com/Apurvashelar/express/pull/<n>` with title `Pin debug 4.4.2 to 4.4.1`. Review Agent's line `No known-malicious versions remain.` is included in the same Lead reply.

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- Needs `GITHUB_TOKEN` on the host that runs Lead Agent.
- Do not send `yes` during a judged demo until you have confirmed the Express fork has no leftover `bluedesk/pin-debug` branch or open pull request.
- 4.4.1 is the last version before the September 2025 compromise. The advisory also names 4.4.3 as a later clean cache-bust.

## Keywords

open a pin pull request, pin malicious debug version, npm supply chain fix, pin package.json

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
