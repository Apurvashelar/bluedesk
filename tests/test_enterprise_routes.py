"""Lead routing for the enterprise demo: pricing, pasted email, paid phish, full audit, report inbox."""

import email
import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("BLUEDESK_OFFLINE", "1")

from bluedesk import orchestrator  # noqa: E402
from bluedesk.lead import Session, handle_text  # noqa: E402
from bluedesk.phish import _analysis_input, _within_daily_limit, _daily  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures" / "phish"


class RouteTest(unittest.TestCase):
    def test_pricing_lists_every_agent(self):
        text, done = handle_text(Session(), "pricing")
        self.assertTrue(done)
        for name in ("Phish Agent", "OffSec Agent", "Threat Intel Agent", "Vuln Agent", "Patch Agent", "Review Agent"):
            self.assertIn(name, text)
        self.assertIn("0.005 FET", text)

    def test_pasted_email_goes_to_phish_engine(self):
        raw = (FIXTURES / "m365_credential_harvest.eml").read_text()
        text, done = handle_text(Session(), raw)
        self.assertTrue(done)
        self.assertIn("Phish Agent: MALICIOUS", text)
        self.assertIn("phish scan", text)

    def test_phish_scan_sample_queues_payment(self):
        session = Session()
        text, done = handle_text(session, "phish scan sample")
        self.assertFalse(done)
        self.assertEqual(session.phish_action, "request_payment")
        self.assertIn("testsafebrowsing.appspot.com", session.pending_phish)
        self.assertIn("0.005", text)

    def test_other_command_clears_pending_phish(self):
        session = Session()
        handle_text(session, "phish scan sample")
        handle_text(session, "ping")
        self.assertEqual(session.phish_action, "")

    def test_full_audit_records_target_and_consent(self):
        session = Session()
        text, done = handle_text(session, "full audit Apurvashelar/kyuto-prod I am authorized to test this target")
        self.assertFalse(done)
        self.assertEqual(session.audit_target, "Apurvashelar/kyuto-prod")
        self.assertTrue(session.audit_consent)
        self.assertIn("Pipeline", text)

    def test_full_audit_without_consent(self):
        target, consent = orchestrator.audit_target("audit github.com/a/b")
        self.assertEqual((target, consent), ("github.com/a/b", False))


class ProfileLimitsTest(unittest.TestCase):
    def test_agentverse_profile_fields_fit(self):
        from bluedesk.lead import AGENTVERSE_DESCRIPTION, ROOT

        from bluedesk.lead import STARTER_PROMPTS
        from bluedesk.specialists import SPECIALISTS

        self.assertLessEqual(len(AGENTVERSE_DESCRIPTION), 300)
        self.assertLessEqual(len(STARTER_PROMPTS), 5)
        for spec in SPECIALISTS:
            self.assertLessEqual(len(spec.prompts), 5)
            self.assertLessEqual(len(spec.description), 300)
        self.assertLessEqual(len((ROOT / "bluedesk" / "AGENT_README.md").read_text()), 80000)


class RoutingOrderTest(unittest.TestCase):
    def test_intel_on_a_github_url_stays_with_intel(self):
        with mock.patch("bluedesk.lead._vuln.scan_repo") as scan, mock.patch(
            "bluedesk.lead._intel.lookup", return_value="Threat Intel Agent: x"
        ):
            text, _ = handle_text(Session(), "intel https://github.com/foo/bar")
        scan.assert_not_called()
        self.assertTrue(text.startswith("Threat Intel Agent"))

    def test_email_with_a_github_link_is_still_an_email(self):
        raw = (
            "From: GitHub <noreply@githuh-security.example>\nTo: dev@acme.example\nSubject: Verify your account now\n\n"
            "Your account will be suspended. Verify immediately: https://github.com/login-verify/x\n"
        )
        with mock.patch("bluedesk.lead.panel.repo") as scan:
            text, _ = handle_text(Session(), raw)
        scan.assert_not_called()
        self.assertTrue(text.startswith("**Phish Agent"))

    def test_bare_github_url_goes_to_vuln(self):
        with mock.patch("bluedesk.lead.panel.repo", return_value="Vuln Agent: CLEAN") as scan:
            text, _ = handle_text(Session(), "is https://github.com/foo/bar safe?")
        scan.assert_called_once_with("https://github.com/foo/bar")
        self.assertIn("Vuln Agent", text)


class AuditPipelineTest(unittest.TestCase):
    def test_every_agent_reports_and_failures_do_not_stop_the_audit(self):
        report = SimpleNamespace(
            verdict="MALICIOUS",
            score=90,
            packages=[{"name": "debug", "exact_version": "4.4.2", "advisories": ["MAL-2025-46974"], "fix": "4.4.1"}],
        )
        with mock.patch("bluedesk.skills.repo_scan.scan_repo", return_value=report), mock.patch(
            "bluedesk.skills.repo_scan.format_repo_report", return_value="Vuln Agent: MALICIOUS"
        ), mock.patch("bluedesk.skills.intel_sources.enrich_one", side_effect=RuntimeError("boom")), mock.patch(
            "bluedesk.offsec.OffSec.assess", return_value="OffSec Agent: grade D (9 findings)"
        ), mock.patch(
            "bluedesk.patch.Patch.open_remediation_pr",
            return_value=SimpleNamespace(ok=True, url="https://github.com/x/pull/1", number=1, message="Patch Agent: https://github.com/x/pull/1"),
        ), mock.patch("bluedesk.review.Review.review_pr", return_value="Review Agent: APPROVE"):
            messages = list(orchestrator.run_audit("Apurvashelar/kyuto-prod", consent=True))
        self.assertEqual(len(messages), 6)
        self.assertTrue(messages[0].startswith("Vuln Agent"))
        self.assertIn("step failed", messages[1])
        self.assertIn("grade D", messages[2])
        self.assertIn("pull/1", messages[3])
        self.assertIn("APPROVE", messages[4])
        self.assertIn("full audit complete", messages[5])
        self.assertIn("kyuto-prod.onrender.com grade D", messages[5])

    def test_patch_refuses_repos_outside_the_write_allowlist(self):
        state = orchestrator.AuditState(target="x", consent=False, owner="someone", repo="else")
        state.flagged = [{"name": "debug", "exact_version": "4.4.2", "fix": "4.4.1", "advisories": ["MAL"]}]
        with mock.patch("bluedesk.patch.Patch.open_remediation_pr") as open_pr:
            text = orchestrator._step_patch(state)
        open_pr.assert_not_called()
        self.assertIn("debug@4.4.1", text.replace("`", ""))
        self.assertIn("no PR was opened", text)

    def test_no_consent_means_offsec_touches_nothing(self):
        state = orchestrator.AuditState(target="x", consent=False, owner="apurvashelar", repo="kyuto-prod")
        with mock.patch("bluedesk.offsec.OffSec.assess") as assess:
            text = orchestrator._step_offsec(state)
        assess.assert_not_called()
        self.assertIn("consent phrase was missing", text)


class ReportInboxTest(unittest.TestCase):
    def test_inline_forward_triages_the_original(self):
        inner = (FIXTURES / "m365_credential_harvest.eml").read_text()
        outer = email.message_from_string(
            "From: Jordan <jordan@acme.example>\nTo: desk@example.com\nSubject: Fwd: password\n\n"
            "Is this real?\n\n---------- Forwarded message ---------\n" + inner
        )
        picked = _analysis_input(outer, outer.as_bytes())
        self.assertIsInstance(picked, str)
        self.assertIn("micros0ft", picked)
        self.assertNotIn("Is this real?", picked)

    def test_daily_limit(self):
        _daily.clear()
        with mock.patch.dict(os.environ, {"MAILBOX_DAILY_LIMIT": "2"}):
            self.assertTrue(_within_daily_limit("a@x.example"))
            self.assertTrue(_within_daily_limit("a@x.example"))
            self.assertFalse(_within_daily_limit("a@x.example"))


if __name__ == "__main__":
    unittest.main()


class ArtexTargetGateTest(unittest.TestCase):
    def test_only_allowlisted_targets_are_approved(self):
        from bluedesk import logic

        pending = {"pending": [
            {"id": 1, "task_id": "7", "decision_source": "target", "tool_input": {"url": "https://kyuto.apurvashelar.me"}},
            {"id": 2, "task_id": "7", "decision_source": "target", "tool_input": {}, "reason": "Target evil.example:443 is not approved for task 7."},
            {"id": 3, "task_id": "8", "decision_source": "target", "tool_input": {"url": "https://kyuto.apurvashelar.me"}},
            {"id": 4, "task_id": "7", "decision_source": "rule", "tool_input": {"url": "https://kyuto.apurvashelar.me"}},
        ]}
        calls = []

        def fake(method, path, body, token, query=None):
            calls.append((method, path, body))
            return 200, (pending if method == "GET" else {})

        with mock.patch.object(logic, "_bearer", return_value="t"), mock.patch.object(logic, "_raw_request", side_effect=fake):
            decided = logic.artex_approve_targets("7")
        self.assertEqual(decided, ["allowed kyuto.apurvashelar.me", "denied evil.example"])
        posts = [(p, b) for m, p, b in calls if m == "POST"]
        self.assertEqual(posts, [
            ("/api/intercept/pending/1/decide", {"decision": "allowed"}),
            ("/api/intercept/pending/2/decide", {"decision": "denied"}),
        ])

    def test_never_raises(self):
        from bluedesk import logic

        with mock.patch.object(logic, "_bearer", side_effect=RuntimeError("down")):
            self.assertEqual(logic.artex_approve_targets("1"), [])


def test_natural_language_starter_prompts_route(monkeypatch):
    monkeypatch.setenv("BLUEDESK_OFFLINE", "1")
    monkeypatch.setenv("TRIBUNAL", "0")
    from bluedesk import lead
    from bluedesk.orchestrator import audit_target

    assert audit_target(lead.STARTER_PROMPTS[0]) == ("Apurvashelar/kyuto-prod", True)
    assert len(lead.STARTER_PROMPTS) <= 5 and len(lead.AGENTVERSE_DESCRIPTION) <= 300
    session = lead.Session()
    reply, _ = lead._route_enterprise(session, lead.STARTER_PROMPTS[2], lead.STARTER_PROMPTS[2].lower())
    assert "Phish Agent" in reply
    reply, _ = lead._route_enterprise(session, lead.STARTER_PROMPTS[3], lead.STARTER_PROMPTS[3].lower())
    assert "185[.]220[.]101[.]1" in reply
    reply, _ = lead._route_enterprise(session, lead.STARTER_PROMPTS[4], lead.STARTER_PROMPTS[4].lower())
    assert "Vulnerability management" in reply and "pricing" in reply.lower()


def test_specialist_prompts_parse():
    from bluedesk import specialists as S

    assert S._PR_PHRASE.search("Security-review pull request #1 on Apurvashelar/kyuto-prod").groups() == (
        "1", "Apurvashelar", "kyuto-prod")
    assert S.extract_iocs("Is the debug@4.4.2 package in our lockfile compromised?") == ["debug@4.4.2"]
    assert S.phish_sample("Our CEO emailed a gift card request")
    for spec in S.SPECIALISTS:
        assert 1 <= len(spec.prompts) <= 5 and len(spec.description) <= 300


def test_leading_mentions_are_stripped():
    from bluedesk.specialists import strip_mentions

    assert strip_mentions("@bluedesk-lead pricing") == "pricing"
    assert strip_mentions("@bluedesk-lead, @bluedesk-vuln: scan repo a/b") == "scan repo a/b"
    assert strip_mentions("email me at a@b.com") == "email me at a@b.com"


def test_questions_fall_back_to_menu_offline(monkeypatch):
    monkeypatch.setenv("BLUEDESK_OFFLINE", "1")
    from bluedesk import lead, specialists as S

    reply, _ = lead.respond(lead.Session(), "How does the Tribunal decide?")
    assert reply.endswith(lead.GREETING)
    review = next(s for s in S.SPECIALISTS if s.key == "review")
    assert S.respond(review, "Do you post on GitHub?") == S.REVIEW_HELP


def test_audit_is_one_consolidated_actionable_message(monkeypatch):
    from types import SimpleNamespace

    from bluedesk import orchestrator as O

    def vuln(state):
        state.owner, state.repo = "Apurvashelar", "kyuto-prod"
        state.report = SimpleNamespace(verdict="MALICIOUS", score=80, findings=[
            SimpleNamespace(title="chalk@5.6.1 is a known-malicious release", file="package.json", line=15, severity="critical")])
        state.flagged = [{"name": "chalk", "exact_version": "5.6.1", "fix": "5.6.0", "advisories": ["MAL-2025-46969"]}]
        return "**Vuln Agent: MALICIOUS**\n**Tribunal: UPHELD, MALICIOUS (95% confidence)**"

    def patch(state):
        state.pr_number, state.pr_url = 1, "https://github.com/Apurvashelar/kyuto-prod/pull/1"
        return "PR"

    offsec = ("**OffSec Agent: grade D (30/100)** for `kyuto-prod.onrender.com`\n\n**What we found**\n"
              "- Medium: Strict-Transport-Security header not set. No header. (A05)\n\n**What to do now**\n"
              "1. Send `Strict-Transport-Security: max-age=31536000`.\n\n**Details**\n- x")
    monkeypatch.setattr(O, "STEPS", [("Vuln Agent", vuln),
        ("Threat Intel Agent", lambda s: "**Threat Intel Agent: MALICIOUS (85/100)**"),
        ("OffSec Agent", lambda s: offsec), ("Patch Agent", patch),
        ("Review Agent", lambda s: "APPROVE. Ran 46 security checks: x. 0 finding(s), 0 high or critical. Posted review: u")])
    text, details = O.consolidated_report("Apurvashelar/kyuto-prod", True)
    assert text.startswith("## kyuto-prod: high risk")
    for needle in ("`chalk@5.6.1` (`package.json:15`, MAL-2025-46969)", "Do this now",
                   "[open pull request 1](https://github.com/Apurvashelar/kyuto-prod/pull/1)",
                   "Add these response headers to the live site: `Strict-Transport-Security: max-age=31536000`", "46 security checks", "Vuln verdict upheld (95%)"):
        assert needle in text, needle
    assert len(text) < 2200 and set(details) == {"vuln", "intel", "offsec", "patch", "review"}
