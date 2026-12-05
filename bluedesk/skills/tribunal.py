"""Tribunal: a three-sub-agent LLM panel that deliberates on a specialist verdict.

Each BlueDesk specialist (Phish, Vuln, Review) produces a deterministic report and a
verdict. Before Lead returns that verdict, three LLM roles debate it:

* Advocate          - argues FOR the verdict, citing only the report.
* Devil's Advocate  - argues AGAINST it and names the strongest benign explanation.
* Judge             - reads the evidence plus both arguments and rules
                      UPHELD / DOWNGRADED / ESCALATED with a confidence and rationale.

Advocate and Devil's Advocate run in parallel; the Judge runs after them.

Design credits (patterns only, no code copied):
- Du, Li, Torralba, Tenenbaum, Mordatch, "Improving Factuality and Reasoning in Language
  Models through Multiagent Debate" (2023, arXiv:2305.14325): several model instances
  argue a position, then a final round reconciles them.
- Zheng et al., "Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena" (2023,
  arXiv:2306.05685): a separate judge model grades the candidate answers.

Guardrails enforced in code, not only in the prompt:
- The Judge may move the verdict by at most one level on the kind's ladder.
- ``hard_floor=True`` (known-bad IOC hit, MAL- advisory) blocks any downgrade.
- Any failure (no key, ``BLUEDESK_OFFLINE=1``, network error, timeout past ``budget_s``)
  returns ``ran=False`` / ``SKIPPED`` and the original verdict stands. Never raises.
- If the Judge returns unparseable JSON, the ruling is UPHELD at confidence 50.

LLM: ASI:One (OpenAI-compatible) at https://api.asi1.ai/v1/chat/completions, key in
``ASI_ONE_API_KEY``, model ``asi1-mini`` unless ``TRIBUNAL_MODEL`` is set. Stdlib only.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import time
import urllib.request
from dataclasses import dataclass

API_URL = "https://api.asi1.ai/v1/chat/completions"
DEFAULT_MODEL = "asi1-mini"
MAX_EVIDENCE = 3500
MAX_TOKENS = 220
TEMPERATURE = 0.2

# Ladders run from least to most severe.
LADDERS: dict[str, list[str]] = {
    "phish": ["clean", "suspicious", "malicious"],
    "intel": ["clean", "suspicious", "malicious"],
    "repo": ["clean", "suspicious", "malicious"],
    "pr_review": ["approve", "request_changes"],
}

RULINGS = ("UPHELD", "DOWNGRADED", "ESCALATED")


@dataclass
class Deliberation:
    subject: str
    original_verdict: str
    final_verdict: str
    ruling: str  # UPHELD | DOWNGRADED | ESCALATED | SKIPPED
    confidence: int
    advocate: str
    devil: str
    rationale: str
    model: str
    elapsed: float
    ran: bool


# --------------------------------------------------------------------------- prompts

_KIND_CONTEXT = {
    "phish": (
        "The subject is an email. The specialist is a deterministic phishing engine. "
        "Its ladder is clean < suspicious < malicious. Weigh sender authentication "
        "(SPF/DKIM/DMARC), lookalike domains, credential-lure language, link targets and "
        "attachments."
    ),
    "intel": (
        "The subject is an indicator of compromise (URL, domain, IP, hash or package). "
        "The ladder is clean < suspicious < malicious. Weigh threat-intel source hits, "
        "domain age and reputation."
    ),
    "repo": (
        "The subject is a source-code repository. The specialist is a deterministic "
        "supply-chain scanner. Its ladder is CLEAN < SUSPICIOUS < MALICIOUS. Weigh "
        "obfuscated loaders, encoded payloads, remote fetch-and-eval, install scripts and "
        "known-malicious package advisories."
    ),
    "pr_review": (
        "The subject is a remediation pull request. The specialist is a deterministic "
        "checklist reviewer. The verdict is APPROVE or REQUEST_CHANGES. Weigh whether "
        "only manifests changed, whether bad versions are gone, whether new risky "
        "dependency sources appear and whether pins are exact."
    ),
}

_COMMON_RULES = (
    "Use only the evidence given. Don't invent indicators. Max 2 sentences. "
    "Write plain English: short sentences, active voice, no filler."
)

_ROLE_PROMPTS = {
    "advocate": (
        "You are the Advocate on a three-member security review panel. Argue FOR the "
        "specialist's verdict. Cite the strongest specific evidence items from the report."
    ),
    "devil": (
        "You are the Devil's Advocate on a three-member security review panel. Argue "
        "AGAINST the specialist's verdict. Look for false positives, benign explanations, "
        "missing evidence and overreach. Your first sentence must state the single strongest "
        "benign explanation, even if it is weak. Do not agree with the verdict. Do not claim a "
        "fact the report does not state."
    ),
    "judge": (
        "You are the Judge on a three-member security review panel. Read the evidence and "
        "both arguments, then rule. UPHELD keeps the verdict. DOWNGRADED moves it one level "
        "less severe. ESCALATED moves it one level more severe. Write your own rationale; do "
        "not copy either argument. Start it with the deciding evidence item and say why the "
        "losing argument fails. Reply with strict JSON only, no prose and no code fences: "
        '{"ruling": "UPHELD|DOWNGRADED|ESCALATED", "verdict": "<final verdict label>", '
        '"confidence": <0-100>, "rationale": "<max 2 sentences>"}'
    ),
}


def _system_prompt(role: str, kind: str, hard_floor: bool) -> str:
    parts = [_ROLE_PROMPTS[role], _KIND_CONTEXT.get(kind, _KIND_CONTEXT["intel"]), _COMMON_RULES]
    if role == "judge" and hard_floor:
        parts.append(
            "The deterministic engine matched a known-bad indicator. You may not move the "
            "verdict below the original."
        )
    return " ".join(parts)


def _case_block(kind: str, subject: str, verdict: str, evidence: str) -> str:
    return (
        f"Kind: {kind}\nSubject: {subject}\nSpecialist verdict: {verdict}\n\n"
        f"Evidence (specialist report):\n{evidence}"
    )


# --------------------------------------------------------------------------- helpers

def _truncate(text: str, limit: int = MAX_EVIDENCE) -> str:
    text = text or ""
    return text if len(text) <= limit else text[:limit] + "\n[...truncated]"


def _two_sentences(text: str, limit: int = 2) -> str:
    text = re.sub(r"\s+", " ", (text or "").strip())
    text = re.sub(r"^(advocate|devil'?s advocate|judge)\s*:\s*", "", text, flags=re.I)
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])", text)
    out = " ".join(parts[:limit]).strip()
    return out[:600]


def _ladder_index(kind: str, label: str) -> int | None:
    ladder = LADDERS.get(kind)
    if not ladder or not label:
        return None
    key = re.sub(r"[\s-]+", "_", label.strip().lower())
    return ladder.index(key) if key in ladder else None


def _styled(kind: str, idx: int, original: str) -> str:
    """Ladder label at idx, in the casing style of the original verdict."""
    label = LADDERS[kind][idx]
    if original.isupper():
        return label.upper()
    if original[:1].isupper() and original[1:].islower():
        return label.capitalize()
    if original.islower():
        return label
    return label.upper()


def _parse_judge(raw: str) -> dict | None:
    if not raw:
        return None
    text = re.sub(r"```(?:json)?", "", raw, flags=re.I)
    m = re.search(r"\{.*?\}", text, flags=re.S)
    candidates = [m.group(0)] if m else []
    m2 = re.search(r"\{.*\}", text, flags=re.S)
    if m2 and (not m or m2.group(0) != m.group(0)):
        candidates.append(m2.group(0))
    for cand in candidates:
        try:
            obj = json.loads(cand)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _chat(model: str, key: str, system: str, user: str, timeout: float) -> str:
    body = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": TEMPERATURE,
            "max_tokens": MAX_TOKENS,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        API_URL,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=max(0.5, timeout)) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    content = data["choices"][0]["message"]["content"]
    if not isinstance(content, str) or not content.strip():
        raise ValueError("empty completion")
    return content.strip()


def _skipped(subject: str, verdict: str, model: str, start: float, why: str = "") -> Deliberation:
    return Deliberation(
        subject=subject,
        original_verdict=verdict,
        final_verdict=verdict,
        ruling="SKIPPED",
        confidence=0,
        advocate="",
        devil="",
        rationale=why,
        model=model,
        elapsed=round(time.monotonic() - start, 2),
        ran=False,
    )


def _apply_ruling(kind: str, verdict: str, judged: dict | None, hard_floor: bool) -> tuple[str, str, int, str]:
    """Return (ruling, final_verdict, confidence, rationale) with code-enforced limits."""
    if judged is None:
        return "UPHELD", verdict, 50, "The judge reply did not parse; the original verdict stands."

    try:
        confidence = int(round(float(judged.get("confidence", 50))))
    except (TypeError, ValueError):
        confidence = 50
    confidence = max(0, min(100, confidence))
    rationale = _two_sentences(str(judged.get("rationale", "")))

    orig_idx = _ladder_index(kind, verdict)
    if orig_idx is None:
        return "UPHELD", verdict, confidence, rationale

    ruling = str(judged.get("ruling", "")).strip().upper()
    target = _ladder_index(kind, str(judged.get("verdict", "")))
    if target is None:
        # Fall back on the ruling word when the label is missing or unknown.
        target = orig_idx + {"ESCALATED": 1, "DOWNGRADED": -1}.get(ruling, 0)

    # One level at most.
    target = max(orig_idx - 1, min(orig_idx + 1, target))
    target = max(0, min(len(LADDERS[kind]) - 1, target))
    # Hard floor: never below the deterministic verdict.
    if hard_floor and target < orig_idx:
        target = orig_idx

    if target > orig_idx:
        ruling = "ESCALATED"
    elif target < orig_idx:
        ruling = "DOWNGRADED"
    else:
        ruling = "UPHELD"
    final = verdict if target == orig_idx else _styled(kind, target, verdict)
    return ruling, final, confidence, rationale


# --------------------------------------------------------------------------- public API

def deliberate(
    kind: str,
    subject: str,
    verdict: str,
    evidence: str,
    hard_floor: bool = False,
    budget_s: float = 12.0,
) -> Deliberation:
    """Run Advocate + Devil's Advocate in parallel, then the Judge. Never raises."""
    start = time.monotonic()
    model = os.environ.get("TRIBUNAL_MODEL", "").strip() or DEFAULT_MODEL
    try:
        kind = (kind or "").strip().lower()
        subject = subject or ""
        verdict = verdict or ""
        if os.environ.get("BLUEDESK_OFFLINE", "").strip() == "1":
            return _skipped(subject, verdict, model, start, "offline")
        key = os.environ.get("ASI_ONE_API_KEY", "").strip()
        if not key:
            return _skipped(subject, verdict, model, start, "no key")

        deadline = start + max(0.5, float(budget_s))
        case = _case_block(kind, subject, verdict, _truncate(evidence))

        def remaining() -> float:
            return deadline - time.monotonic()

        pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        try:
            f_adv = pool.submit(_chat, model, key, _system_prompt("advocate", kind, hard_floor), case, remaining())
            f_dev = pool.submit(_chat, model, key, _system_prompt("devil", kind, hard_floor), case, remaining())
            done, not_done = concurrent.futures.wait([f_adv, f_dev], timeout=max(0.0, remaining()))
            if not_done:
                return _skipped(subject, verdict, model, start, "timeout")
            advocate = _two_sentences(f_adv.result())
            devil = _two_sentences(f_dev.result())
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        if remaining() <= 0.3:
            return _skipped(subject, verdict, model, start, "timeout")
        judge_user = (
            f"{case}\n\nAdvocate argued: {advocate}\n\nDevil's Advocate argued: {devil}\n\n"
            "Rule now. Strict JSON only."
        )
        jpool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            f_j = jpool.submit(_chat, model, key, _system_prompt("judge", kind, hard_floor), judge_user, remaining())
            raw = f_j.result(timeout=max(0.0, remaining()))
        except concurrent.futures.TimeoutError:
            return _skipped(subject, verdict, model, start, "timeout")
        finally:
            jpool.shutdown(wait=False, cancel_futures=True)

        ruling, final, confidence, rationale = _apply_ruling(kind, verdict, _parse_judge(raw), hard_floor)
        return Deliberation(
            subject=subject,
            original_verdict=verdict,
            final_verdict=final,
            ruling=ruling,
            confidence=confidence,
            advocate=advocate,
            devil=devil,
            rationale=rationale,
            model=model,
            elapsed=round(time.monotonic() - start, 2),
            ran=True,
        )
    except Exception as exc:  # noqa: BLE001 - the tribunal must never break a report
        return _skipped(subject or "", verdict or "", model, start, f"error: {type(exc).__name__}")


def format_deliberation(d: Deliberation) -> str:
    """Markdown block for the report. One line when the panel did not run. Never raises."""
    try:
        if not d.ran:
            if d.rationale == "offline":
                return "**Tribunal:** skipped (offline mode); the deterministic verdict stands."
            if d.rationale == "no key":
                return "**Tribunal:** skipped (no LLM key); the deterministic verdict stands."
            if d.rationale == "timeout":
                return "**Tribunal:** skipped (time budget exceeded); the deterministic verdict stands."
            return "**Tribunal:** skipped (LLM unavailable); the deterministic verdict stands."
        header = (
            f"**Tribunal (3 sub-agents, {d.model}, {d.elapsed:.1f}s): "
            f"{d.ruling}: {d.final_verdict}, confidence {d.confidence}%**"
        )
        if d.ruling != "UPHELD":
            header += f"\n- Original verdict: {d.original_verdict}."
        lines = [
            header,
            f"- Advocate: {d.advocate or 'no argument returned.'}",
            f"- Devil's advocate: {d.devil or 'no argument returned.'}",
            f"- Judge: {d.rationale or 'no rationale returned.'}",
        ]
        return "\n".join(lines)
    except Exception:  # noqa: BLE001
        return "**Tribunal:** skipped (no LLM key); the deterministic verdict stands."
