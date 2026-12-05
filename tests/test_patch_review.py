"""Patch Agent remediation PR and Review Agent PR review, with all HTTP mocked."""

from __future__ import annotations

import base64
import json
import os
import unittest
from unittest import mock

from bluedesk.github_pr import GitHubError
from bluedesk.patch import Patch
from bluedesk.review import Review
from bluedesk.skills.pr_review import evaluate
from bluedesk.skills.remediation import patch_lockfile, plan_remediation

REPO = "Apurvashelar/kyuto-prod"
BRANCH = "bluedesk/npm-remediation"
BAD_PKG = {
    "name": "kyuto-prod",
    "scripts": {"start": "node server.js"},
    "dependencies": {"chalk": "5.6.1", "cors": "^2.8.5", "debug": "4.4.2", "express": "^4.21.2"},
}
GOOD_PKG = {
    "name": "kyuto-prod",
    "scripts": {"start": "node server.js"},
    "dependencies": {"chalk": "5.6.0", "cors": "^2.8.5", "debug": "4.4.1", "express": "^4.21.2"},
}
LOCK = {
    "name": "kyuto-prod",
    "lockfileVersion": 3,
    "packages": {
        "": {"dependencies": {"chalk": "5.6.1", "debug": "4.4.2"}},
        "node_modules/chalk": {"version": "5.6.1", "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.6.1.tgz", "integrity": "sha512-bad"},
        "node_modules/debug": {"version": "4.4.2", "resolved": "https://registry.npmjs.org/debug/-/debug-4.4.2.tgz", "integrity": "sha512-bad"},
        "node_modules/ms": {"version": "2.1.3"},
    },
}
DIST = {
    ("chalk", "5.6.0"): {"tarball": "https://registry.npmjs.org/chalk/-/chalk-5.6.0.tgz", "integrity": "sha512-chalk560"},
    ("debug", "4.4.1"): {"tarball": "https://registry.npmjs.org/debug/-/debug-4.4.1.tgz", "integrity": "sha512-debug441"},
}


def _content(data) -> dict:
    text = data if isinstance(data, str) else json.dumps(data, indent=2) + "\n"
    return {"content": base64.b64encode(text.encode()).decode(), "sha": "sha-" + str(abs(hash(text)) % 1000)}


def _404(method, path):
    return GitHubError(f"{method} {path} -> 404 Not Found")


class FakeGitHub:
    """Tiny in-memory GitHub: files per ref, branches, pulls, recorded calls."""

    def __init__(self, files: dict[str, dict], *, open_pr: dict | None = None, branch_exists: bool = False):
        self.files = {ref: dict(tree) for ref, tree in files.items()}
        self.open_pr = open_pr
        self.branch_exists = branch_exists
        self.calls: list[tuple[str, str, dict | None]] = []
        self.fail_on: str | None = None
        if branch_exists and BRANCH not in self.files:
            self.files[BRANCH] = dict(self.files["main"])

    def __call__(self, method, path, token, body=None):
        self.calls.append((method, path, body))
        if self.fail_on and self.fail_on in f"{method} {path}":
            raise GitHubError(f"{method} {path} -> 500 boom")
        base = f"/repos/{REPO}"
        if method == "GET" and path == base:
            return {"default_branch": "main"}
        if method == "GET" and path.startswith(base + "/git/ref/heads/"):
            ref = path.rsplit("/heads/", 1)[1]
            if ref == "main" or (ref == BRANCH and self.branch_exists):
                return {"object": {"sha": f"{ref}-sha"}}
            raise _404(method, path)
        if method == "GET" and "/contents/" in path:
            fname, ref = path.split("/contents/", 1)[1].split("?ref=", 1)
            ref = ref.replace("%2F", "/")
            tree = self.files.get(ref) or self.files.get({"main-sha": "main", "head-sha": "head"}.get(ref, ""), {})
            if fname not in tree:
                raise _404(method, path)
            return _content(tree[fname])
        if method == "POST" and path == base + "/git/refs":
            self.branch_exists = True
            self.files[BRANCH] = dict(self.files["main"])
            return {"ref": body["ref"]}
        if method == "PATCH" and path.startswith(base + "/git/refs/heads/"):
            self.files[BRANCH] = dict(self.files["main"])
            return {"ref": "x"}
        if method == "PUT" and "/contents/" in path:
            fname = path.split("/contents/", 1)[1]
            self.files.setdefault(body["branch"], {})[fname] = base64.b64decode(body["content"]).decode()
            return {"content": {"sha": "new"}}
        if method == "GET" and path.startswith(base + "/pulls?head="):
            return [self.open_pr] if self.open_pr else []
        if method == "POST" and path == base + "/pulls":
            return {"html_url": f"https://github.com/{REPO}/pull/5", "number": 5}
        if method == "PATCH" and path.startswith(base + "/pulls/"):
            return {"html_url": self.open_pr["html_url"]}
        raise AssertionError(f"unexpected {method} {path}")

    def methods(self, method: str, needle: str) -> list[dict | None]:
        return [b for m, p, b in self.calls if m == method and needle in p]


class RemediationPlanTest(unittest.TestCase):
    def test_both_pins_and_findings_merge_local_wins(self):
        findings = [
            {"name": "debug", "exact_version": "4.4.2", "fix": "9.9.9", "advisories": [{"id": "OSV-EXTRA-1"}]},
            {"name": "left-pad", "from": "1.3.0", "to": "1.3.1", "advisories": ["GHSA-aaaa-bbbb-cccc"]},
            {"name": "express", "from": "4.21.2", "to": "4.22.0"},  # range in manifest, not an exact pin
        ]
        pkg = dict(BAD_PKG, dependencies=dict(BAD_PKG["dependencies"], **{"left-pad": "1.3.0"}))
        plan = plan_remediation(pkg, findings)
        by = {p.name: p for p in plan.pins}
        self.assertEqual(set(by), {"chalk", "debug", "left-pad"})
        self.assertEqual(by["debug"].to_version, "4.4.1")  # local table wins
        self.assertIn("OSV-EXTRA-1", by["debug"].ids)
        self.assertEqual(by["left-pad"].source, "osv")
        self.assertEqual(plan.patched["dependencies"]["chalk"], "5.6.0")
        self.assertEqual(plan.patched["dependencies"]["express"], "^4.21.2")

    def test_lockfile_patch_uses_registry_dist(self):
        plan = plan_remediation(BAD_PKG)
        new, notes = patch_lockfile(LOCK, plan.pins, lookup=lambda n, v: DIST[(n, v)])
        self.assertEqual(new["packages"]["node_modules/chalk"]["integrity"], "sha512-chalk560")
        self.assertEqual(new["packages"]["node_modules/debug"]["resolved"], DIST[("debug", "4.4.1")]["tarball"])
        self.assertEqual(new["packages"][""]["dependencies"]["debug"], "4.4.1")
        none, _ = patch_lockfile(LOCK, plan.pins, lookup=lambda n, v: None)
        self.assertIsNone(none)


class PatchRemediationTest(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok-secret"}, clear=False)
        self.env.start()
        self.dist = mock.patch("bluedesk.patch.registry_dist", side_effect=lambda n, v: DIST[(n, v)])
        self.dist.start()

    def tearDown(self):
        self.dist.stop()
        self.env.stop()

    def run_with(self, fake, **kw):
        with mock.patch("bluedesk.github_pr._request", side_effect=fake):
            return Patch().open_remediation_pr(REPO, **kw)

    def test_opens_pr_without_lockfile(self):
        fake = FakeGitHub({"main": {"package.json": BAD_PKG}})
        result = self.run_with(fake)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(result.number, 5)
        self.assertTrue(result.message.startswith("Patch Agent:"))
        self.assertEqual(fake.methods("POST", "/git/refs")[0]["ref"], f"refs/heads/{BRANCH}")
        puts = fake.methods("PUT", "/contents/")
        self.assertEqual(len(puts), 1)
        pinned = json.loads(fake.files[BRANCH]["package.json"])
        self.assertEqual(pinned["dependencies"], GOOD_PKG["dependencies"])
        pull = fake.methods("POST", "/pulls")[0]
        self.assertEqual(pull["head"], BRANCH)
        self.assertEqual(pull["base"], "main")
        for needle in ("chalk", "debug", "https://osv.dev/vulnerability/MAL-2025-46969",
                       "https://github.com/advisories/GHSA-4x49-vf9v-38px", "npm ci", "Rotate",
                       "Generated by BlueDesk Patch Agent; reviewed by Review Agent"):
            self.assertIn(needle, pull["body"])

    def test_lockfile_present_is_updated_in_same_branch(self):
        fake = FakeGitHub({"main": {"package.json": BAD_PKG, "package-lock.json": LOCK}})
        result = self.run_with(fake)
        self.assertTrue(result.ok, result.message)
        lock = json.loads(fake.files[BRANCH]["package-lock.json"])
        self.assertEqual(lock["packages"]["node_modules/chalk"]["version"], "5.6.0")
        self.assertEqual(lock["packages"]["node_modules/debug"]["integrity"], "sha512-debug441")
        self.assertIn("package-lock.json", result.message)

    def test_existing_open_pr_is_refreshed_not_duplicated(self):
        pr = {"html_url": f"https://github.com/{REPO}/pull/4", "number": 4}
        fake = FakeGitHub({"main": {"package.json": BAD_PKG}, BRANCH: {"package.json": GOOD_PKG}},
                          open_pr=pr, branch_exists=True)
        result = self.run_with(fake)
        self.assertTrue(result.ok)
        self.assertIn("PR already open: https://github.com/Apurvashelar/kyuto-prod/pull/4", result.message)
        self.assertEqual(result.number, 4)
        self.assertFalse(fake.methods("POST", "/pulls"))
        self.assertFalse(fake.methods("PUT", "/contents/"))  # already pinned: no new commit
        self.assertFalse(fake.methods("PATCH", "/git/refs"))  # never force-reset under an open PR
        self.assertTrue(fake.methods("PATCH", "/pulls/4"))

    def test_stale_branch_without_pr_is_reset_and_reopened(self):
        fake = FakeGitHub({"main": {"package.json": BAD_PKG}, BRANCH: {"package.json": {"junk": 1}}},
                          branch_exists=True)
        result = self.run_with(fake)
        self.assertTrue(result.ok, result.message)
        reset = fake.methods("PATCH", "/git/refs/heads/")
        self.assertEqual(reset[0], {"sha": "main-sha", "force": True})
        self.assertEqual(result.url, f"https://github.com/{REPO}/pull/5")

    def test_no_token_returns_would_be_diff(self):
        fake = FakeGitHub({"main": {"package.json": BAD_PKG}})
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": ""}):
            result = self.run_with(fake)
        self.assertFalse(result.ok)
        self.assertIn("GITHUB_TOKEN is not set", result.message)
        self.assertIn('-    "chalk": "5.6.1"', result.diff)
        self.assertIn('+    "debug": "4.4.1"', result.message)
        self.assertFalse(fake.methods("PUT", "/contents/"))

    def test_api_errors_never_raise_or_leak_token(self):
        for stage in ("GET /repos/Apurvashelar/kyuto-prod", "/contents/package.json", "POST /repos/Apurvashelar/kyuto-prod/pulls", "PUT"):
            fake = FakeGitHub({"main": {"package.json": BAD_PKG}})
            fake.fail_on = stage
            result = self.run_with(fake)
            self.assertFalse(result.ok, stage)
            self.assertTrue(result.message.startswith("Patch Agent:"))
            self.assertNotIn("tok-secret", result.message)
        with mock.patch("bluedesk.github_pr._request", side_effect=RuntimeError("socket gone")):
            result = Patch().open_remediation_pr(REPO)
        self.assertFalse(result.ok)
        result = Patch().open_remediation_pr("not a repo")
        self.assertFalse(result.ok)

    def test_clean_repo_needs_no_pr(self):
        fake = FakeGitHub({"main": {"package.json": GOOD_PKG}})
        result = self.run_with(fake)
        self.assertIn("no PR needed", result.message)
        self.assertFalse(fake.methods("POST", "/pulls"))


def _pr_files(*names, patch=""):
    return [{"filename": n, "patch": patch} for n in names]


class ReviewPrTest(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok-secret"}, clear=False)
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def fake(self, head_pkg, files, head_lock=None, fail=None):
        calls = []
        head_tree = {"package.json": head_pkg}
        if head_lock is not None:
            head_tree["package-lock.json"] = head_lock

        def request(method, path, token, body=None):
            calls.append((method, path, body))
            if fail and fail in path:
                raise GitHubError(f"{method} {path} -> 502 bad gateway")
            if method == "GET" and path.endswith("/pulls/5"):
                return {"html_url": f"https://github.com/{REPO}/pull/5",
                        "head": {"sha": "head-sha", "ref": BRANCH, "repo": {"full_name": REPO}},
                        "base": {"sha": "main-sha", "ref": "main"}}
            if "/pulls/5/files" in path:
                return files
            if "/contents/" in path:
                fname, ref = path.split("/contents/", 1)[1].split("?ref=", 1)
                tree = head_tree if ref == "head-sha" else {"package.json": BAD_PKG}
                if fname not in tree:
                    raise _404(method, path)
                return _content(tree[fname])
            if method == "POST" and path.endswith("/pulls/5/reviews"):
                return {"html_url": f"https://github.com/{REPO}/pull/5#pullrequestreview-1"}
            raise AssertionError(f"unexpected {method} {path}")

        return request, calls

    def test_approve_and_post_comment_review(self):
        request, calls = self.fake(GOOD_PKG, _pr_files("package.json"))
        with mock.patch("bluedesk.github_pr._request", side_effect=request):
            text = Review().review_pr(REPO, 5)
        self.assertTrue(text.startswith("**Review Agent:"))
        self.assertIn("Review Agent: APPROVE", text)
        self.assertIn("4/4", text)
        posted = [b for m, p, b in calls if m == "POST" and p.endswith("/reviews")][0]
        self.assertEqual(posted["event"], "COMMENT")
        self.assertEqual(posted["commit_id"], "head-sha")
        self.assertIn("APPROVE", posted["body"])

    def test_request_changes_when_debug_still_bad(self):
        head = dict(GOOD_PKG, dependencies=dict(GOOD_PKG["dependencies"], debug="4.4.2"))
        request, calls = self.fake(head, _pr_files("package.json"))
        with mock.patch("bluedesk.github_pr._request", side_effect=request):
            text = Review().review_pr(REPO, 5, post=False)
        self.assertIn("REQUEST_CHANGES", text)
        self.assertIn("debug@4.4.2", text)
        self.assertFalse([c for c in calls if c[0] == "POST"])

    def test_request_changes_for_git_url_dep_script_and_extra_file(self):
        head = dict(GOOD_PKG, dependencies=dict(GOOD_PKG["dependencies"], helper="github:evil/helper"),
                    scripts={"start": "node server.js", "postinstall": "node x.js"})
        review = evaluate(_pr_files("package.json", "server.js"), BAD_PKG, head)
        self.assertEqual(review.verdict, "REQUEST_CHANGES")
        failed = {c.key for c in review.checks if not c.ok}
        self.assertEqual(failed, {"manifests_only", "no_new_sources", "exact_pins"})

    def test_lockfile_must_agree_and_stay_on_registry(self):
        head_lock = json.loads(json.dumps(LOCK))
        head_lock["packages"]["node_modules/chalk"]["version"] = "5.6.0"
        review = evaluate(
            _pr_files("package.json", "package-lock.json",
                      patch='+      "resolved": "https://evil.example/chalk.tgz",'),
            BAD_PKG, GOOD_PKG, head_lock,
        )
        failed = {c.key for c in review.checks if not c.ok}
        self.assertEqual(failed, {"malicious_gone", "no_new_sources", "exact_pins"})

    def test_api_errors_never_raise(self):
        request, _ = self.fake(GOOD_PKG, _pr_files("package.json"), fail="/pulls/5")
        with mock.patch("bluedesk.github_pr._request", side_effect=request):
            text = Review().review_pr(REPO, 5)
        self.assertTrue(text.startswith("Review Agent: could not review"))
        self.assertNotIn("tok-secret", text)
        request, _ = self.fake(GOOD_PKG, _pr_files("package.json"), fail="/reviews")
        with mock.patch("bluedesk.github_pr._request", side_effect=request):
            text = Review().review_pr(REPO, 5)
        self.assertIn("Review Agent: APPROVE", text)
        self.assertIn("Verdict not posted", text)

    def test_existing_report_still_works(self):
        self.assertEqual(Review().report(GOOD_PKG), "Review Agent: No known-malicious versions remain.")


if __name__ == "__main__":
    unittest.main()
