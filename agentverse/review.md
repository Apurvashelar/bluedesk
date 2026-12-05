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

**Review the real pull request.** After Patch Agent opens the remediation PR, Review Agent reads it through the GitHub API (the PR files, plus package.json at the base and head) and runs a checklist:

- (a) only dependency manifests and lockfiles changed
- (b) every flagged malicious version is gone from the head package.json and lockfile
- (c) no new git, URL, tarball or `file:` dependencies, no new install scripts, and no lockfile entries that resolve outside registry.npmjs.org
- (d) every changed version is an exact pin, and the lockfile agrees with it

The verdict is `APPROVE` only if all four checks pass; otherwise it is `REQUEST_CHANGES`. It is posted on the PR as a `COMMENT` review, because GitHub does not let a token approve its own PR, so the verdict goes in the review body. The checklist style follows danger.js and reviewdog.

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

### Example 2: Reviewing the remediation PR

```
Review Agent: PR #1 https://github.com/Apurvashelar/kyuto-prod/pull/1 verdict APPROVE (4/4 checks passed).
- [x] Only dependency manifests changed: touched: package.json
- [x] Every flagged malicious version is gone: fixed: chalk 5.6.1 -> 5.6.0, debug 4.4.2 -> 4.4.1
- [x] No new git/URL/tarball deps or install scripts: all changed specs resolve from the npm registry; no install hooks added
- [x] Changed versions are exact pins: exact: chalk@5.6.0, debug@4.4.1 (no lockfile in repo)
Posted review: https://github.com/Apurvashelar/kyuto-prod/pull/1#pullrequestreview-...
```

### Example 3: Something still pinned

If a known-malicious version is still in the file, the line is `Review Agent: Still present: <package>@<version> (<ids>).`

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- Same two-package table as Vuln Agent. It will not catch a compromise that is not in that table.

## Keywords

re-check package.json, review npm pin, known-malicious versions remain, supply chain review

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
