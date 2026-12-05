![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:supply-chain](https://img.shields.io/badge/supply_chain-0F766E)
![tag:npm](https://img.shields.io/badge/npm-CB3837)

# BlueDesk Review Agent

Review Agent re-checks package.json after a pin is applied, using the same advisory table as Vuln Agent. The step that writes the fix does not grade itself.

Review Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

## What I can do

**Re-check the pinned file.** After you reply `yes` to a pin report, Review Agent looks at the tree with the pin applied and reports either `No known-malicious versions remain.` or `Still present: <package>@<version> (<advisory ids>).`

**Stay on the same facts.** This is not a second model and not a live OSV query. It is an independent pass over the same table, so a pin that missed a second bad version still gets flagged.

## How to use

Input, through Lead Agent: `yes` after `check express` or `check fixture`. You do not message Review Agent directly.

Output: a line that starts with `Review Agent:` and a clean or still-present summary. It appears in the same Lead reply as the Patch Agent URL.

## Example queries

- `check express` then `yes`
- `check fixture` then `yes`

## Sample responses

### Example 1: Clean after the debug pin

**You ask Lead:** `yes` after the Express report

**Review Agent reports:**

```
Review Agent: No known-malicious versions remain.
```

### Example 2: Something still pinned

If a known-malicious version is still in the file, the line is `Review Agent: Still present: <package>@<version> (<ids>).`

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- Same two-package table as Vuln Agent. It will not catch a compromise that is not in that table.

## Keywords

re-check package.json, review npm pin, known-malicious versions remain, supply chain review

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
