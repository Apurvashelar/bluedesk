"""Patch Agent: Renovate-style version selection, lockfile/overrides, PR body. Offline, no network."""

from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timezone
from unittest import mock

from bluedesk.patch import Patch
from bluedesk.skills import patch_versions as pv
from bluedesk.skills.patch_plan import fix_version, format_plan, lock_occurrences, overrides_for, plan_remediation
from bluedesk.skills.remediation import plan_remediation as manifest_plan
from bluedesk.skills.remediation import pr_body

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)
OLD = "2025-01-01T00:00:00Z"


def packument(versions: dict[str, str], repo: str = "git+https://github.com/acme/lib.git", deprecated=()) -> dict:
    return {
        "versions": {v: ({"deprecated": "no"} if v in deprecated else {"gitHead": f"{i:07x}abc"}) for i, v in enumerate(versions, 1)},
        "time": versions,
        "repository": {"type": "git", "url": repo},
    }


def osv(vid: str, events: list[dict] | None = None, versions: list[str] | None = None, name: str = "lib") -> dict:
    return {"id": vid, "affected": [{"package": {"name": name, "ecosystem": "npm"},
                                     "ranges": [{"type": "SEMVER", "events": events or []}],
                                     "versions": versions or []}]}


def offline_fetch(docs: dict, vulns: dict):
    return (lambda name, timeout=4.0: docs.get(name)), (lambda name, timeout=4.0: vulns.get(name))


class OsvRangeTest(unittest.TestCase):
    def test_fixed_is_exclusive_and_last_affected_inclusive(self):
        fixed = osv("GHSA-x", [{"introduced": "0"}, {"fixed": "1.2.3"}])
        self.assertTrue(pv.affected_by("1.2.2", fixed))
        self.assertFalse(pv.affected_by("1.2.3", fixed))
        last = osv("GHSA-y", [{"introduced": "0"}, {"last_affected": "4.4.0"}])
        self.assertTrue(pv.affected_by("4.4.0", last))
        self.assertFalse(pv.affected_by("4.4.1", last))
        mal = osv("MAL-1", versions=["2.0.1"])
        self.assertTrue(pv.affected_by("2.0.1", mal))
        self.assertFalse(pv.affected_by("2.0.0", mal))

    def test_change_types(self):
        self.assertEqual(pv.change_type("1.2.3", "1.2.4"), "patch")
        self.assertEqual(pv.change_type("1.2.3", "1.3.0"), "minor")
        self.assertEqual(pv.change_type("1.2.3", "2.0.0"), "major")
        self.assertEqual(pv.change_type("5.6.1", "5.6.0"), "rollback")
        self.assertTrue(pv.breaking("0.2.0", "0.3.0"))
        self.assertFalse(pv.breaking("1.2.0", "1.3.0"))

    def test_github_repo_and_compare(self):
        doc = packument({"1.0.0": OLD, "1.0.1": OLD})
        self.assertEqual(pv.github_repo(doc), "https://github.com/acme/lib")
        self.assertEqual(pv.github_repo({"repository": "github:a/b"}), "https://github.com/a/b")
        self.assertTrue(pv.compare_url(doc, "https://github.com/acme/lib", "1.0.0", "1.0.1").startswith(
            "https://github.com/acme/lib/compare/"))
        self.assertEqual(pv.compare_url(doc, "https://github.com/acme/lib", "9.9.9", "1.0.1"), "")


class SelectVersionTest(unittest.TestCase):
    def test_prefers_patch_then_minor_skips_prerelease_deprecated_and_vulnerable(self):
        doc = packument({"1.2.3": OLD, "1.2.4": OLD, "1.2.5": OLD, "1.2.6-beta.1": OLD, "1.3.0": OLD, "2.0.0": OLD},
                        deprecated=("1.2.5",))
        vulns = [osv("GHSA-a", [{"introduced": "0"}, {"fixed": "1.2.5"}])]
        self.assertEqual(pv.select_version("1.2.3", doc, vulns, now=NOW)[0], "1.3.0")  # 1.2.4 vulnerable, 1.2.5 deprecated
        self.assertEqual(pv.select_version("1.2.3", doc, [], now=NOW)[0], "1.2.4")

    def test_major_only_and_none_safe(self):
        doc = packument({"1.0.0": OLD, "1.1.0": OLD, "2.0.0": OLD})
        vulns = [osv("GHSA-b", [{"introduced": "0"}, {"fixed": "2.0.0"}])]
        target, reason = pv.select_version("1.0.0", doc, vulns, now=NOW)
        self.assertEqual(target, "2.0.0")
        self.assertIn("major", reason)
        allbad = [osv("GHSA-c", [{"introduced": "0"}, {"last_affected": "2.0.0"}])]
        self.assertIsNone(pv.select_version("1.0.0", doc, allbad, now=NOW)[0])

    def test_rollback_when_newest_is_malicious_and_minimum_release_age(self):
        doc = packument({"3.0.0": OLD, "3.0.1": OLD, "3.0.2": "2026-12-04T23:00:00Z"})
        vulns = [osv("MAL-9", versions=["3.0.1"])]
        # 3.0.2 is only an hour old: Renovate's minimumReleaseAge prefers the aged 3.0.0 rollback
        self.assertEqual(pv.select_version("3.0.1", doc, vulns, now=NOW)[0], "3.0.0")


class PlanRemediationTest(unittest.TestCase):
    FLAGGED = [
        {"name": "debug", "exact_version": "4.4.2", "advisories": ["GHSA-4x49-vf9v-38px", "MAL-2025-46974"],
         "fix": "pin 4.4.1", "malicious": True, "field": "dependencies"},
        {"name": "hbs", "exact_version": "4.4.0", "advisories": ["GHSA-7f5c-rpf4-86p8"],
         "fix": "upgrade to a version outside the advisory range", "field": "devDependencies"},
    ]

    def test_fix_text_parsing(self):
        self.assertEqual(fix_version("pin 4.4.1"), "4.4.1")
        self.assertEqual(fix_version("v2.0.0"), "2.0.0")
        self.assertEqual(fix_version("upgrade to a version outside the advisory range"), "")

    def test_known_good_wins_and_hbs_unresolved(self):
        docs = {"debug": packument({"4.4.0": OLD, "4.4.1": OLD, "4.4.3": OLD}, "git://github.com/debug-js/debug.git"),
                "hbs": packument({"4.3.1": OLD, "4.4.0": OLD})}
        vulns = {"debug": [osv("MAL-2025-46974", versions=["4.4.2"], name="debug")],
                 "hbs": [osv("GHSA-7f5c-rpf4-86p8", [{"introduced": "0"}, {"last_affected": "4.4.0"}], name="hbs")]}
        fp, fo = offline_fetch(docs, vulns)
        plan = plan_remediation(self.FLAGGED, fetch_packument=fp, fetch_osv=fo, now=NOW, slug="o/r")
        [pin] = plan["pins"]
        self.assertEqual((pin["name"], pin["from"], pin["to"]), ("debug", "4.4.2", "4.4.1"))
        self.assertEqual(pin["change_type"], "rollback")
        self.assertEqual(pin["confidence"], "high")
        self.assertEqual(pin["newer_clean"], "4.4.3")
        self.assertEqual(pin["release_notes_url"], "https://github.com/debug-js/debug/releases")
        self.assertEqual([u["name"] for u in plan["unresolved"]], ["hbs"])
        self.assertIn("devDependency", plan["unresolved"][0]["reason"])
        self.assertNotIn("breaking change risk", plan["labels"])
        self.assertIn("npm install debug@4.4.1 --save-exact", plan["commands"])
        self.assertIn("npm ci", plan["commands"])
        text = plan["text"]
        for needle in ("**What we found**", "**What to do now**", "**Details**", "No pull request was opened",
                       "rotate npm, GitHub and cloud tokens", "No package-lock.json is committed"):
            self.assertIn(needle, text)
        self.assertNotIn("—", text)
        self.assertLess(len(text), 3500)

    def test_chalk_and_debug_keep_demo_pins_offline(self):
        plan = plan_remediation([{"name": "chalk", "exact_version": "5.6.1", "advisories": ["MAL-2025-46969"]},
                                 self.FLAGGED[0]], online=False)
        self.assertEqual({p["name"]: p["to"] for p in plan["pins"]}, {"chalk": "5.6.0", "debug": "4.4.1"})
        self.assertIn("Planned offline", plan["text"])

    def test_major_jump_gets_breaking_label(self):
        docs = {"lib": packument({"1.0.0": OLD, "2.0.0": OLD})}
        vulns = {"lib": [osv("GHSA-m", [{"introduced": "0"}, {"fixed": "2.0.0"}])]}
        fp, fo = offline_fetch(docs, vulns)
        plan = plan_remediation([{"name": "lib", "exact_version": "1.0.0", "advisories": ["GHSA-m"]}],
                                fetch_packument=fp, fetch_osv=fo, now=NOW)
        self.assertEqual(plan["pins"][0]["to"], "2.0.0")
        self.assertTrue(plan["breaking"])
        self.assertIn("breaking change risk", plan["labels"])
        self.assertEqual(plan["pins"][0]["confidence"], "low")

    def test_registry_down_falls_back_to_fix_text(self):
        down = lambda name, timeout=4.0: None  # noqa: E731
        plan = plan_remediation([{"name": "lib", "exact_version": "1.0.0", "advisories": ["GHSA-z"], "fix": "1.0.5"},
                                 {"name": "other", "exact_version": "1.0.0", "advisories": ["GHSA-q"], "fix": "see advisory"}],
                                fetch_packument=down, fetch_osv=down)
        self.assertEqual(plan["pins"][0]["to"], "1.0.5")
        self.assertEqual(plan["pins"][0]["confidence"], "low")
        self.assertEqual(plan["unresolved"][0]["name"], "other")

    def test_slow_registry_respects_budget(self):
        import time

        def slow(name, timeout=4.0):
            time.sleep(1.5)
            return None

        start = time.monotonic()
        plan_remediation(self.FLAGGED, fetch_packument=slow, fetch_osv=slow, budget_s=0.3)
        self.assertLess(time.monotonic() - start, 1.2)


class LockfileTest(unittest.TestCase):
    LOCK = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"debug": "4.4.2", "express": "^4"}},
            "node_modules/debug": {"version": "4.4.2"},
            "node_modules/express/node_modules/debug": {"version": "4.4.2"},
            "node_modules/send/node_modules/debug": {"version": "2.6.9"},
        },
    }

    def test_occurrences_and_overrides(self):
        self.assertEqual(lock_occurrences(self.LOCK, "debug", "4.4.2"),
                         ["node_modules/debug", "node_modules/express/node_modules/debug"])
        pins = [{"name": "debug", "from": "4.4.2", "to": "4.4.1"}]
        self.assertEqual(overrides_for(pins, self.LOCK, {"dependencies": {"debug": "4.4.2"}}), {"debug": "$debug"})
        transitive_only = {"lockfileVersion": 1, "dependencies": {"express": {"version": "4.0.0", "dependencies": {
            "chalk": {"version": "5.6.1"}}}}}
        self.assertEqual(lock_occurrences(transitive_only, "chalk", "5.6.1"), ["node_modules/express/node_modules/chalk"])
        self.assertEqual(overrides_for([{"name": "chalk", "from": "5.6.1", "to": "5.6.0"}], transitive_only, {}),
                         {"chalk": "5.6.0"})
        self.assertEqual(overrides_for(pins, {"packages": {"node_modules/debug": {"version": "4.4.2"}}},
                                       {"dependencies": {"debug": "4.4.2"}}), {})

    def test_plan_lists_lockfile_entries(self):
        plan = plan_remediation([{"name": "debug", "exact_version": "4.4.2", "advisories": []}], online=False,
                                lock=self.LOCK, manifest={"dependencies": {"debug": "4.4.2"}})
        self.assertEqual(plan["overrides"], {"debug": "$debug"})
        self.assertIn("Lockfile entries to regenerate", plan["text"])
        self.assertIn('"overrides"', plan["text"])


class PrBodyTest(unittest.TestCase):
    def test_body_has_table_urgency_links_and_aftercare(self):
        pkg = {"dependencies": {"chalk": "5.6.1", "debug": "4.4.2"}}
        plan = manifest_plan(pkg)
        meta = plan_remediation([{"name": "chalk", "exact_version": "5.6.1"}, {"name": "debug", "exact_version": "4.4.2"}],
                                online=False)
        meta["pins"][0]["release_notes_url"] = "https://github.com/chalk/chalk/releases"
        body = pr_body(plan, ["package.json"], None, meta)
        for needle in ("| Package | From | To | Change type | Advisory | Confidence |", "rollback", "high",
                       "### Why this is urgent", "### Release notes", "https://github.com/chalk/chalk/releases",
                       "https://osv.dev/vulnerability/MAL-2025-46969", "npm audit signatures", "--provenance",
                       "CI logs", "Purge dependency caches", "Rotate", "npm ci",
                       "_Generated by BlueDesk Patch Agent; reviewed by Review Agent._"):
            self.assertIn(needle, body)
        self.assertNotIn("—", body)
        self.assertIn("Why this is urgent", pr_body(plan, ["package.json"]))  # still works without meta


class DryRunTest(unittest.TestCase):
    def test_dry_run_never_writes(self):
        pkg = {"name": "x", "dependencies": {"debug": "4.4.2"}}
        calls = []

        def fake_read_json(token, owner, name, path, ref):
            return (pkg, "sha", json.dumps(pkg)) if path == "package.json" else (None, None, None)

        def no_write(method, path, token, body=None):
            calls.append((method, path))
            if method != "GET":
                raise AssertionError(f"write attempted: {method} {path}")
            return []

        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}), \
                mock.patch("bluedesk.github_pr.read_json", side_effect=fake_read_json), \
                mock.patch("bluedesk.github_pr._request", side_effect=no_write), \
                mock.patch("bluedesk.skills.patch_versions.fetch_packument", return_value=None), \
                mock.patch("bluedesk.skills.patch_versions.fetch_osv", return_value=None):
            result = Patch().plan("o/r", findings=[{"name": "debug", "exact_version": "4.4.2", "advisories": ["MAL-2025-46974"]}],
                                  base="main")
        self.assertTrue(result.ok, result.message)
        self.assertIn("remediation plan", result.message)
        self.assertIn('+    "debug": "4.4.1"', result.diff)
        self.assertTrue(all(m == "GET" for m, _ in calls))


if __name__ == "__main__":
    unittest.main()
