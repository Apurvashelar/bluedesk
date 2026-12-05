![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:phishing](https://img.shields.io/badge/phishing-B45309)

# BlueDesk Phish Agent

Phish Agent triages a suspicious email, page, or link the way an email-security analyst would. It reports each check it ran and each check it did not run.

Phish Agent is not registered on Agentverse today. It runs inside BlueDesk Lead Agent. Reach it through Lead Agent at `agent1qwfnuv3u452nn8eq7wklp4jn9zlt2e06s9nlj890rr0xwvdc907dqj82yd3`.

Try Lead in ASI:One: https://asi1.ai/shared-chat/76e78184-e4d2-4c3e-9d43-45f7c1a77ea5

In ASI:One, type in the message box, not the To: search. The phishing verdict may show in the task details panel instead of the chat bubble. Replies can take 1 to 2 minutes or need a reload.

## What I can do

Phish Agent is an email-security analyst you can hire per email. Paste a raw `.eml` (str or bytes, multipart, base64 or quoted-printable, HTML-only, or a forwarded `message/rfc822`), headers plus body, HTML, plain text, a single URL, or defanged IOCs (`hxxp`, `[.]`, `(dot)`). It returns a verdict (`malicious`, `suspicious`, or `clean`), a 0-100 risk score, and an analyst-style report.

The engine is offline, standard-library Python. It re-implements the logic of known open-source tools and does not vendor their code:

- **Parsing, modeled on ninoseki/eml_analyzer.** Headers, text and HTML bodies, and attachments with SHA-256, size, and type.
- **Observable extraction, ThePhish / emailrep style.** URLs from text and HTML `href`/`src`/`action`/meta refresh. SafeLinks, Proofpoint URLDefense v2/v3, and Google redirect wrappers are decoded. Output is refanged and deduped, with domains and hashes.
- **Detection rules, modeled on Sublime Security's open rules.**
  - SPF/DKIM/DMARC from `Authentication-Results`, `ARC-Authentication-Results`, and `Received-SPF`.
  - From vs Reply-To vs Return-Path mismatch.
  - Display-name impersonation of brands, executives, or another domain's address.
  - Lookalike domains for about 30 brands: homoglyphs, edit distance of 2 or less, brand in a subdomain, punycode/IDN.
  - Link tricks: anchor text that shows a different domain, IP hosts, shorteners, `@` in the URL, high-abuse TLDs, `data:` URIs, off-domain password forms.
  - Risky attachments: executables, disk images, HTML/SVG, macro documents, double extensions, MIME mismatch, risky files inside a zip.
- **NLP lure/sentiment analysis (lexicon-based).** Weighted phrase lexicons score urgency, fear, credential requests, financial and gift-card asks, authority, secrecy, and reward. The report lists the matched phrases. This is not a machine-learning model.
- **MITRE ATT&CK on every indicator.** T1566.001, T1566.002, T1598, T1656, T1583.001, T1056.003.
- **Recommended actions.** Block the sender, purge the message from mailboxes, block URLs, reset credentials if anyone clicked, verify payments out of band, and report to abuse contacts.

The Safe Browsing test URL `https://testsafebrowsing.appspot.com/s/phishing.html` is in a local IOC set. It is flagged malicious with no network call.

**Vendors only when called.** The engine makes no network calls. Threat-intel lines such as VirusTotal results appear only when the Threat Intel Agent's enrichment callback runs and returns them. That callback gets at most 10 deduped IOCs. With no callback, the report names no vendor. If `VIRUSTOTAL_API_KEY` or `URLSCAN_API_KEY` is set, the legacy link check may call the VirusTotal public API or search existing urlscan.io results. Every reply says whether each vendor was called. A missing vendor call is never reported as clean.

**Report-phishing inbox.** `poll_once` reads unseen Gmail messages, runs the full analysis, and replies to the employee who forwarded the message. It never replies to an attacker's Reply-To address.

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
- The local IOC set is small. Reputation comes only from the enrichment callback or a vendor key.
- Heuristics and lexicons can still miss a novel lure or flag an unusual legitimate email. Treat the score as triage, not proof.

## Keywords

phishing email analysis, eml analyzer, BEC detection, lookalike domain, DMARC check, credential phishing, MITRE T1566, check a suspicious link, VirusTotal public API

## Metadata

Part of BlueDesk, SJSU Fetch-a-thon 2026. Code: https://github.com/Apurvashelar/bluedesk
