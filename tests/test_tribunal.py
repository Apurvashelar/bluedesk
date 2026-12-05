"""Tests for the Tribunal deliberation skill. urlopen is mocked; no network."""

from __future__ import annotations

import io
import json
import time
from unittest import mock

import pytest

from bluedesk.skills import tribunal
from bluedesk.skills.tribunal import Deliberation, deliberate, format_deliberation

EVIDENCE = (
    "From: security@paypa1.com (lookalike of paypal.com, edit distance 1). "
    "SPF fail, DMARC fail. Link to hxxps://paypa1-login.top/verify. "
    "Lure: 'your account will be suspended within 24 hours'."
)


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
        return False


def _fake_urlopen(judge_reply: str, delay: float = 0.0):
    calls = []

    def _open(req, timeout=None):
        payload = json.loads(req.data.decode())
        system = payload["messages"][0]["content"]
        calls.append(system)
        assert req.get_header("Authorization") == "Bearer test-key"
        assert payload["temperature"] == 0.2
        if delay:
            time.sleep(delay)
        if system.startswith("You are the Advocate"):
            text = "The sender domain paypa1.com is a lookalike of paypal.com. SPF and DMARC both fail."
        elif system.startswith("You are the Devil"):
            text = "The strongest benign explanation is a misconfigured marketing sender. No credential form was captured."
        else:
            text = judge_reply
        body = json.dumps({"choices": [{"message": {"content": text}}]}).encode()
        return _Resp(body)

    return _open, calls


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("ASI_ONE_API_KEY", "test-key")
    monkeypatch.delenv("BLUEDESK_OFFLINE", raising=False)
    monkeypatch.delenv("TRIBUNAL_MODEL", raising=False)


def _judge(ruling, verdict, conf=90, why="The lookalike domain with SPF fail decides it."):
    return json.dumps({"ruling": ruling, "verdict": verdict, "confidence": conf, "rationale": why})


def test_happy_path_upheld():
    opener, calls = _fake_urlopen("```json\n" + _judge("UPHELD", "malicious", 94) + "\n```")
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("phish", "email from security@paypa1.com", "malicious", EVIDENCE)
    assert d.ran is True
    assert d.ruling == "UPHELD"
    assert d.final_verdict == "malicious"
    assert d.confidence == 94
    assert "lookalike" in d.advocate
    assert "benign" in d.devil
    assert d.model == "asi1-mini"
    assert len(calls) == 3
    assert any(c.startswith("You are the Judge") for c in calls)


def test_model_override(monkeypatch):
    monkeypatch.setenv("TRIBUNAL_MODEL", "asi1")
    opener, _ = _fake_urlopen(_judge("UPHELD", "MALICIOUS"))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("repo", "github.com/x/y", "MALICIOUS", "stager")
    assert d.model == "asi1"


def test_bad_json_falls_back_to_upheld():
    opener, _ = _fake_urlopen("I think it is malicious, sorry no JSON.")
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("phish", "email", "suspicious", EVIDENCE)
    assert d.ran is True
    assert d.ruling == "UPHELD"
    assert d.final_verdict == "suspicious"
    assert d.confidence == 50


def test_timeout_skips():
    opener, _ = _fake_urlopen(_judge("UPHELD", "malicious"), delay=1.0)
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        t0 = time.monotonic()
        d = deliberate("phish", "email", "malicious", EVIDENCE, budget_s=0.6)
        assert time.monotonic() - t0 < 0.95
    assert d.ran is False
    assert d.ruling == "SKIPPED"
    assert d.final_verdict == "malicious"


def test_network_error_skips():
    def boom(req, timeout=None):
        raise OSError("connection refused")

    with mock.patch.object(tribunal.urllib.request, "urlopen", boom):
        d = deliberate("phish", "email", "malicious", EVIDENCE)
    assert d.ran is False and d.ruling == "SKIPPED"


def test_no_key_skips(monkeypatch):
    monkeypatch.delenv("ASI_ONE_API_KEY", raising=False)
    with mock.patch.object(tribunal.urllib.request, "urlopen", side_effect=AssertionError("no network")):
        d = deliberate("phish", "email", "malicious", EVIDENCE)
    assert d.ran is False
    assert d.ruling == "SKIPPED"
    assert d.final_verdict == "malicious"


def test_offline_skips(monkeypatch):
    monkeypatch.setenv("BLUEDESK_OFFLINE", "1")
    with mock.patch.object(tribunal.urllib.request, "urlopen", side_effect=AssertionError("no network")):
        d = deliberate("repo", "github.com/x/y", "MALICIOUS", "x")
    assert d.ran is False and d.ruling == "SKIPPED"


def test_hard_floor_blocks_downgrade():
    opener, _ = _fake_urlopen(_judge("DOWNGRADED", "suspicious", 70))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("intel", "paypa1.com", "malicious", EVIDENCE, hard_floor=True)
    assert d.ruling == "UPHELD"
    assert d.final_verdict == "malicious"


def test_downgrade_allowed_without_floor():
    opener, _ = _fake_urlopen(_judge("DOWNGRADED", "suspicious", 70))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("phish", "email", "malicious", EVIDENCE)
    assert d.ruling == "DOWNGRADED"
    assert d.final_verdict == "suspicious"


def test_two_level_move_clamped_to_one():
    opener, _ = _fake_urlopen(_judge("DOWNGRADED", "clean", 80))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("repo", "github.com/x/y", "MALICIOUS", "loader")
    assert d.ruling == "DOWNGRADED"
    assert d.final_verdict == "SUSPICIOUS"  # original casing style kept

    opener, _ = _fake_urlopen(_judge("ESCALATED", "MALICIOUS", 80))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("phish", "email", "Clean", "x")
    assert d.ruling == "ESCALATED"
    assert d.final_verdict == "Suspicious"


def test_pr_review_either_direction():
    opener, _ = _fake_urlopen(_judge("ESCALATED", "request_changes", 75))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("pr_review", "PR #1", "APPROVE", "checklist")
    assert d.ruling == "ESCALATED"
    assert d.final_verdict == "REQUEST_CHANGES"

    opener, _ = _fake_urlopen(_judge("DOWNGRADED", "APPROVE", 75))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("pr_review", "PR #1", "REQUEST_CHANGES", "checklist")
    assert d.ruling == "DOWNGRADED"
    assert d.final_verdict == "APPROVE"


def test_ruling_consistent_with_verdict_and_confidence_clamped():
    opener, _ = _fake_urlopen(_judge("ESCALATED", "malicious", 250))
    with mock.patch.object(tribunal.urllib.request, "urlopen", opener):
        d = deliberate("phish", "email", "malicious", EVIDENCE)
    assert d.ruling == "UPHELD"
    assert d.confidence == 100


def test_format_ran():
    d = Deliberation(
        subject="github.com/x/y",
        original_verdict="MALICIOUS",
        final_verdict="MALICIOUS",
        ruling="UPHELD",
        confidence=94,
        advocate="A base64 stager sits in .env.",
        devil="It could be a test fixture.",
        rationale="The Function.constructor loader decides it.",
        model="asi1-mini",
        elapsed=2.13,
        ran=True,
    )
    out = format_deliberation(d)
    lines = out.splitlines()
    assert lines[0] == "**Tribunal (3 sub-agents, asi1-mini, 2.1s): UPHELD: MALICIOUS, confidence 94%**"
    assert lines[1] == "- Advocate: A base64 stager sits in .env."
    assert lines[2] == "- Devil's advocate: It could be a test fixture."
    assert lines[3] == "- Judge: The Function.constructor loader decides it."


def test_format_skipped(monkeypatch):
    monkeypatch.delenv("ASI_ONE_API_KEY", raising=False)
    d = deliberate("phish", "email", "malicious", EVIDENCE)
    out = format_deliberation(d)
    assert out == "**Tribunal:** skipped (no LLM key); the deterministic verdict stands."
    assert "\n" not in out


def test_parse_judge_defensive():
    assert tribunal._parse_judge('Sure! {"ruling": "UPHELD", "verdict": "clean", "confidence": 60, "rationale": "x"} done') == {
        "ruling": "UPHELD",
        "verdict": "clean",
        "confidence": 60,
        "rationale": "x",
    }
    assert tribunal._parse_judge("no json") is None
    assert tribunal._parse_judge("") is None
