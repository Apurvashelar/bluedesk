![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)
![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)
![tag:security](https://img.shields.io/badge/security-1F4E79)
![tag:multi-agent](https://img.shields.io/badge/multi_agent-7C3AED)

# BlueDesk Tribunal

Tribunal is a panel of three LLM sub-agents. It checks a specialist verdict before Lead Agent returns it. Phish Agent, Vuln Agent and Review Agent each produce a deterministic report with a verdict. Tribunal debates that verdict and adds a short ruling to the report.

Tribunal is not a separate agent on Agentverse. It runs inside BlueDesk Lead Agent.

## The panel

- **Advocate.** Argues for the specialist verdict. It cites only evidence from the report.
- **Devil's Advocate.** Argues against the verdict. It looks for false positives, benign explanations, missing evidence and overreach. It names the single strongest benign explanation. It must not invent facts.
- **Judge.** Reads the evidence and both arguments. It rules `UPHELD`, `DOWNGRADED` or `ESCALATED`. It gives a final verdict, a confidence from 0 to 100 and a rationale of one or two sentences. It cites the deciding evidence item.

The Advocate and the Devil's Advocate run in parallel. The Judge runs after them.

## Rules in code

The prompts state these rules. The code also enforces them, so a model cannot break them.

- The Judge can move the verdict by one level only. Ladders: `clean < suspicious < malicious` (phish, intel), `CLEAN < SUSPICIOUS < MALICIOUS` (repo), `APPROVE` / `REQUEST_CHANGES` (PR review).
- A known-bad IOC hit or a `MAL-` advisory sets a hard floor. The Judge cannot go below the original verdict.
- The ruling always matches the verdict move.
- If the Judge reply is not valid JSON, the ruling is `UPHELD` at confidence 50.
- If there is no API key, if `BLUEDESK_OFFLINE=1` is set, if the network fails or if the time budget (12 s by default) runs out, Tribunal skips. The deterministic verdict stands.

## Example output

```
**Tribunal (3 sub-agents, asi1-mini, 2.3s): UPHELD: MALICIOUS, confidence 95%**
- Advocate: The repository contains a postinstall script that executes a remote fetch-and-eval loader. ...
- Devil's advocate: The base64 string is likely a standard development configuration for a third-party API service. ...
- Judge: The evidence confirms a remote fetch-and-eval loader disguised as a postinstall script. ...
```

## Model

Tribunal uses ASI:One (`asi1-mini` by default; set `TRIBUNAL_MODEL` to change it). It sends temperature 0.2 and about 220 tokens per role. A full panel takes about 2 to 4 seconds.

## Credits

- Du, Li, Torralba, Tenenbaum and Mordatch, "Improving Factuality and Reasoning in Language Models through Multiagent Debate" (2023). Several model instances argue a position, then a final round reconciles them.
- Zheng et al., "Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena" (2023). A separate judge model grades the candidate answers.
