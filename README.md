# BlueDesk

Desk is a Fetch.ai mailbox agent. Zerodon pins known-malicious npm versions, Gate checks the file again, PatchMan opens the pull request, Intel checks links, and Breakman scans only an allowlisted host after consent. The work runs in one process (`DEMO_INPROCESS=1`).

## Run the pin check

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. python3 scripts/print_pins.py
PYTHONPATH=. python3 -m unittest
```

`print_pins.py` reads `fixtures/package.json` (chalk 5.6.1, debug 4.4.2). It does not run `npm install`.

## Talk to Desk

```bash
export BLUEDESK_SEED="choose-a-long-random-seed"
PYTHONPATH=. python3 -m bluedesk.desk
```

Leave that process running. Open the Agentverse Inspector link it prints and connect the mailbox. In ASI:One:

1. `check fixture`
2. `yes`
3. Paste `https://testsafebrowsing.appspot.com/s/phishing.html`
4. `scan scanme.nmap.org`, then reply `I am authorized to test this target` (connectivity only). `scan kyuto-prod` is the owner-owned target and opens no socket.
5. `check express` for the September 2025 debug pin, then `yes`
6. `scan repo` for the static tasks.json IOC, or `check email` for the spoofed phishing fixture

## Demo scenarios

`check express` loads `fixtures/express-compromised/package.json`, a thin Express 5.3.0 app that pins `debug@4.4.2` (`MAL-2025-46974`, `GHSA-4x49-vf9v-38px`). Zerodon flags it, PatchMan pins to `4.4.1`, and Gate's re-check is clean. It is not a clone of Express, and nothing in that folder should be installed. `check fixture` is still the chalk@5.6.1 path.

`scan repo` asks Zerodon to read the local tasks.json fixture and flag the folder-open pattern. It does not clone or execute a remote repo. `check email` asks Intel to score the local spoofed mail. The link is the Safe Browsing test URL, matched from a local IOC set, so the malicious verdict does not need a network call.

`python3 -m bluedesk.bureau` starts the same Desk process.

PatchMan's default `GITHUB_REPO` is `Apurvashelar/kyuto-prod`. Set the variable only to point the pin pull request somewhere else. Breakman treats `kyuto-prod` as that owner-owned target and does not connect to it. `scanme.nmap.org` stays the only connectivity allowlist.

## Secrets Desk does not have yet

| Variable | Used by | If it is missing |
| --- | --- | --- |
| `GITHUB_TOKEN` | PatchMan | The pin text still prints. No pull request is opened. |
| `GITHUB_REPO` | PatchMan | Defaults to `Apurvashelar/kyuto-prod`. Set `OWNER/REPO` to override. |
| `GMAIL_ADDRESS` and `GMAIL_APP_PASSWORD` | Intel inbox | `python3 -m bluedesk.intel` exits with that message. Chat link checks still work. |
| `VIRUSTOTAL_API_KEY` | Intel | The reply says VirusTotal Public API was not called. |
| `URLSCAN_API_KEY` | Intel | The reply says urlscan.io was not called. |
| `BLUEDESK_JUICE_SHOP` | Breakman | Optional host you own, for a baseline. scanme.nmap.org stays connectivity-only. The authorized owner-owned target is `kyuto-prod`. |
| A funded Dorado wallet | Intel deep scan | The payment card can be sent, but verification stays false at 0 FET. |

What was adapted from the Fetch examples and the market notes is in [docs/SKILLS.md](docs/SKILLS.md). The earlier build plan is in [docs/PLAN_FINAL.md](docs/PLAN_FINAL.md).
