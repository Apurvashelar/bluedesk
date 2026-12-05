# What was adapted

The demo path is still `logic.py`. These names are the chat voices, not six processes.

| Name | Adapted from | What landed in code |
| --- | --- | --- |
| Lead Agent | Fetch chat protocol | Mailbox agent. Every chat gets an ack, text, and end-session only on a final answer. Run it with `python -m bluedesk.lead`. |
| Vuln Agent | supply-chain-security, supply-chain-guard | OSV identity for chalk@5.6.1 and debug@4.4.2, severity, a pin, cache-clean and token-rotation text. No `npm install`. |
| Patch Agent | GitHub REST, not an MCP server | `GITHUB_TOKEN` and `GITHUB_REPO` (default `Apurvashelar/kyuto-prod`). Two commits, Review Agent between them. |
| Review Agent | same advisory table as Vuln Agent | Re-reads the file. Does not call an LLM. |
| Phish Agent | fet-example seller, honest free APIs | Link check names VirusTotal Public API and urlscan.io only when called. Deep scan asks for 0.1 FET on Dorado (`atestfet`) before those calls. IMAP inbox is `python -m bluedesk.phish`. |
| OffSec Agent | security-scanner report shape, consented baseline | Consent sentence plus allowlist. The owner-owned repo Apurvashelar/kyuto-prod is acknowledged with no socket. scanme.nmap.org, kyuto-prod.onrender.com (https://kyuto-prod.onrender.com), and kyuto.apurvashelar.me are connectivity checks. Say `scan kyuto-prod.onrender.com`, then `I am authorized to test this target`. Juice Shop, if configured, is ZAP baseline or nuclei info/low when the binary exists. The report uses type, severity, description, and suggested fix. It is not the Vuln Agent path. |

`DEMO_INPROCESS` defaults to 1, same idea as the hackathon quickstarter's orchestrator but without a process per name. `python -m bluedesk.bureau` starts Lead Agent only.

## Demo scenarios

- **Express fork and the September 2025 debug compromise.** `fixtures/express-compromised/package.json` is a thin app, not a clone of Express. It depends on `express@5.3.0` (which depends on `debug@^4.4.0`) and pins `debug@4.4.2` (`MAL-2025-46974`, `GHSA-4x49-vf9v-38px`). `accepts` and `cookie` are ordinary neighbors. Say `check express`. Vuln Agent flags that pin. Patch Agent's pin is `4.4.1`. Review Agent's re-check is clean. `debug@4.4.3` is also clean and is not the urgent pin. Do not `npm install`. The chalk@5.6.1 fixture is unchanged: `check fixture` still does chalk first, then debug.
- **Vuln Agent, static repo IOC.** `scan repo` reads only `tests/fixtures/react-fe-exam/.vscode/tasks.json`. That file is the folder-open task described in the uploaded IOC note (label `eslint-check`, the jsonkeeper base64). Vuln Agent does not clone or run the live repo. A hit is `CRITICAL`, with the matched rule, the file and label, the decoded URL, and the remediation line.
- **Phish Agent, phishing mail.** `check email` reads `tests/fixtures/verify-account.eml`, a spoofed "verify your account" message whose link is `http://testsafebrowsing.appspot.com/s/phishing.html`. That URL is in the local IOC set, so the verdict is malicious with no network call. VirusTotal and urlscan are still reported as not called.
