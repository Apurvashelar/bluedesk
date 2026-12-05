![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:phishing](https://img.shields.io/badge/phishing-B45309)

# BlueDesk Phish Agent

Phish Agent gives a verdict on a link or an email. It states what it checked and what it did not. A missing vendor call is never reported as clean.

Phish Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

In ASI:One, type in the message box, not the To: search. The phishing verdict may show in the task details panel instead of the chat bubble. Replies can take 1 to 2 minutes or need a reload.

## What I can do

**Score the email fixture.** Say `check email` in the Lead chat. Phish Agent reads a local spoofed verification message and returns a verdict plus the sender. The demo sender is `security@paypa1.com`. The Safe Browsing test URL in that mail is matched from a local IOC set, with no network call required for that label.

**Score a pasted link.** Paste a URL into the Lead chat. The same local list flags the Safe Browsing test pages. `example.com` is a local clean fixture. Any other URL is unknown unless a vendor is called.

**Call vendors only when keyed.** If `VIRUSTOTAL_API_KEY` or `URLSCAN_API_KEY` is set, Phish Agent may call the VirusTotal public API or search existing urlscan.io results. BlueDesk does not submit user URLs to urlscan.io. Each reply names the source as called or not called.

The paid deep scan is not a Phish Agent product. Lead Agent takes `deep scan <host>` plus the consent phrase, requests 0.1 FET on Dorado testnet, verifies the payment, and dispatches the job to the OffSec worker. See the Lead and OffSec READMEs.

## How to use

Input, through Lead Agent: `check email`, or a message that contains `http://` or `https://`.

Output: a report that starts with `Phish Agent:`, then the verdict, the sender when an email was scored, evidence, and a called-or-not line for each vendor.

## Example queries

- `check email`
- `https://testsafebrowsing.appspot.com/s/phishing.html`
- `https://example.com`

## Sample responses

### Example 1: Spoofed verification mail

**You ask Lead:** `check email`

**Phish Agent reports:**

```
Phish Agent: malicious
Sender: security@paypa1.com
Verdict: malicious
- Google Safe Browsing test page (testsafebrowsing.appspot.com) is in the local IOC set. This label is not a VirusTotal or urlscan verdict.
VirusTotal Public API: not called. ...
urlscan.io: not called. ...
```

## Limitations

- Not a registered agent. Reach it through BlueDesk Lead.
- The chat path reads a local email fixture. A Gmail inbox poll exists in the code but needs `GMAIL_ADDRESS` and `GMAIL_APP_PASSWORD`, and it is not the ASI:One demo.
- The local IOC set is small. Unknown URLs stay unknown unless a vendor key is set.

## Keywords

phishing email verdict, check a suspicious link, Safe Browsing test page, spoofed sender, VirusTotal public API

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
