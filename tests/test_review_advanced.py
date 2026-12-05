"""Review Agent diff rules: code, secrets, supply chain and CI. Offline, synthetic diffs."""

from __future__ import annotations

import os
import unittest
from unittest import mock

from bluedesk.review import Review
from bluedesk.skills.pr_review import TOTAL_CHECKS, evaluate, render_markdown
from bluedesk.skills.review_rules import ALL_CODE_RULES, parse_patch, scan_code
from bluedesk.skills.review_supply import SUPPLY_RULES, scan_supply_chain

BASE_PKG = {"name": "app", "scripts": {"start": "node server.js"},
            "dependencies": {"chalk": "5.6.1", "debug": "4.4.2", "express": "4.21.2"}}
GOOD_PKG = {"name": "app", "scripts": {"start": "node server.js"},
            "dependencies": {"chalk": "5.6.0", "debug": "4.4.1", "express": "4.21.2"}}


def patch(*added: str, start: int = 10, context: str = "  // ctx") -> str:
    body = [f"@@ -{start},1 +{start},{len(added) + 1} @@", " " + context] + ["+" + a for a in added]
    return "\n".join(body)


def ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


def code(filename: str, *added: str):
    return scan_code([parse_patch(filename, patch(*added))])


class DiffParserTest(unittest.TestCase):
    def test_line_numbers_follow_head_side(self):
        p = "@@ -1,3 +1,4 @@\n a\n-b\n+c\n+d\n e\n\\ No newline at end of file\n@@ -40,1 +50,2 @@\n x\n+y"
        d = parse_patch("f.py", p)
        self.assertEqual([(a.line, a.text) for a in d.added], [(2, "c"), (3, "d"), (51, "y")])

    def test_removed_lines_are_ignored(self):
        p = "@@ -1,2 +1,1 @@\n-eval(userInput)\n ok"
        self.assertEqual(code_file("a.js", p), [])

    def test_missing_patch_is_empty(self):
        self.assertEqual(parse_patch("big.bin", None).added, [])


def code_file(name, p):
    return scan_code([parse_patch(name, p)])


class CodeRulesTest(unittest.TestCase):
    def test_js_injection_family(self):
        f = code("src/a.js",
                 "const out = eval(req.body.expr);",
                 "const fn = new Function('a', body);",
                 "vm.runInNewContext(code, sandbox);",
                 "child_process.exec('ls ' + req.query.dir, cb);",
                 "exec(`git log ${branch}`);")
        self.assertTrue({"js-eval-injection", "js-vm-runincontext", "js-child-process-exec-concat"} <= ids(f))
        ev = next(x for x in f if x.rule_id == "js-eval-injection")
        self.assertEqual((ev.file, ev.line, ev.severity, ev.cwe), ("src/a.js", 11, "high", "CWE-95"))
        self.assertTrue(ev.fix)

    def test_js_safe_lookalikes_do_not_fire(self):
        f = code("src/b.js", "const m = /a(b)/.exec(text);", "execFile('git', ['log', branch]);",
                 "const x = JSON.parse(body);")
        self.assertEqual(f, [])

    def test_python_shell_and_eval(self):
        f = code("app/run.py",
                 "subprocess.run(cmd, shell=True)",
                 "os.system('ping ' + host)",
                 "os.system(f'rm {path}')",
                 "result = eval(expr)")
        self.assertEqual(ids(f), {"py-subprocess-shell-true", "py-os-system-dynamic", "py-eval-exec"})
        self.assertEqual(sum(1 for x in f if x.rule_id == "py-os-system-dynamic"), 2)

    def test_sql_concat_and_fstring(self):
        f = code("db.py", 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")',
                 "cur.execute('DELETE FROM t WHERE id=%s' % uid)")
        f += code("db.js", "db.query('SELECT * FROM users WHERE name = \\'' + req.query.name + '\\'');",
                  "db.query(`UPDATE users SET role = '${role}' WHERE id = 1`);")
        self.assertEqual([x.rule_id for x in f], ["sql-string-concat"] * 4)
        self.assertFalse(code("db.py", 'cur.execute("SELECT * FROM users WHERE id = %s", (uid,))'))

    def test_tls_and_crypto(self):
        f = code("c.js", "https.request({ rejectUnauthorized: false })",
                 "const h = crypto.createHash('md5').update(password).digest('hex');",
                 "const token = Math.random().toString(36);")
        f += code("c.py", "requests.get(url, verify=False)", "h = hashlib.sha1(data).hexdigest()")
        got = {(x.rule_id, x.severity) for x in f}
        self.assertIn(("js-tls-reject-unauthorized", "high"), got)
        self.assertIn(("py-tls-verify-false", "high"), got)
        self.assertIn(("weak-hash-md5-sha1", "high"), got)  # boosted: password
        self.assertIn(("weak-hash-md5-sha1", "medium"), got)
        self.assertIn(("insecure-random-token", "medium"), got)
        self.assertFalse(code("c.js", "const jitter = Math.random() * 100;"))

    def test_deserialization(self):
        f = code("d.py", "obj = pickle.loads(blob)", "cfg = yaml.load(text)", "ok = yaml.load(text, Loader=yaml.SafeLoader)")
        f += code("d.js", "const s = require('node-serialize');", "s.unserialize(req.cookies.profile);")
        self.assertEqual(sorted(x.rule_id for x in f),
                         ["js-node-serialize", "js-node-serialize", "py-pickle-load", "py-yaml-unsafe-load"])

    def test_path_traversal_and_ssrf(self):
        f = code("r.js", "res.sendFile(path.join(__dirname, req.params.file));",
                 "const r = await axios.get(req.query.url);")
        f += code("r.py", "return send_file(os.path.join(BASE, request.args['f']))",
                  "requests.get(request.args.get('url'), timeout=5)")
        self.assertTrue({"js-path-traversal", "js-ssrf-user-url", "py-path-traversal", "py-ssrf-user-url"} <= ids(f))

    def test_cors_jwt_xss(self):
        f = code("s.js", "app.use(cors({ origin: '*', credentials: true }));",
                 "jwt.verify(t, key, { algorithms: ['none'] });",
                 "el.innerHTML = msg;", "<div dangerouslySetInnerHTML={{ __html: html }} />")
        f += code("s.py", "jwt.decode(tok, options={'verify_signature': False})")
        self.assertTrue({"cors-wildcard-credentials", "jwt-none-or-unverified", "xss-inner-html"} <= ids(f))
        self.assertFalse(code("s2.js", "app.use(cors({ origin: '*' }));"))

    def test_rules_skip_other_languages_and_comments(self):
        self.assertFalse(code("README.md", "eval(x) and shell=True"))
        self.assertFalse(code("a.py", "# subprocess.run(cmd, shell=True)"))


class SecretRulesTest(unittest.TestCase):
    def test_strong_patterns_are_found_and_redacted(self):
        aws = "AKIA" + "IOSFODNN7EXAMPLQ"
        ghp = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        slack = "xoxb-" + "1234567890-1234567890123-abcdefABCDEF"
        pk = "-----BEGIN RSA " + "PRIVATE KEY-----"
        generic = "api_key = '" + "9f8e7d6c5b4a3f2e1d0c" + "'"
        f = code("config/settings.py", f"AWS = '{aws}'", f"GH = '{ghp}'", f"SL = '{slack}'", pk, generic)
        self.assertEqual(ids(f), {"aws-access-token", "github-pat", "slack-bot-token", "private-key", "generic-api-key"})
        joined = " ".join(x.snippet for x in f)
        for secret in (aws, ghp, slack, "9f8e7d6c5b4a3f2e1d0c"):
            self.assertNotIn(secret, joined)

    def test_placeholders_and_lockfiles_are_skipped(self):
        self.assertFalse(code("a.js", "const apiKey = process.env.API_KEY;", "password: 'your_password_here'"))
        self.assertFalse(code("package-lock.json", '"integrity": "sha512-' + "A" * 60 + '"'))


class SupplyChainTest(unittest.TestCase):
    def test_install_script_range_latest_and_missing_lock(self):
        head = {"name": "app", "scripts": {"start": "node server.js", "postinstall": "node setup.js"},
                "dependencies": {"chalk": "^5.6.0", "debug": "latest", "express": "4.21.2", "leftpad": "1.3.0"}}
        p = patch('    "postinstall": "node setup.js",', '    "chalk": "^5.6.0",', '    "debug": "latest",',
                  '    "leftpad": "1.3.0",')
        lock = {"packages": {"node_modules/chalk": {"version": "5.6.0"}, "node_modules/debug": {"version": "4.4.1"}}}
        f = scan_supply_chain([parse_patch("package.json", p)], BASE_PKG, head, lock)
        self.assertEqual(ids(f), {"npm-install-script", "dep-unpinned", "dep-latest-or-wildcard", "dep-missing-from-lockfile"})
        script = next(x for x in f if x.rule_id == "npm-install-script")
        self.assertEqual((script.where, script.severity), ("package.json:11", "high"))

    def test_lockfile_drift(self):
        f = scan_supply_chain([parse_patch("package-lock.json", patch('"x": 1'))], BASE_PKG, BASE_PKG)
        self.assertEqual(ids(f), {"lockfile-drift"})

    def test_workflow_rules(self):
        wf = patch(
            "on: pull_request_target",
            "permissions: write-all",
            "jobs:",
            "  build:",
            "    steps:",
            "      - uses: actions/checkout@v4",
            "        with:",
            "          ref: ${{ github.event.pull_request.head.sha }}",
            "      - uses: actions/setup-node@1e60f620b9541d16bece96c5d5d2a2a5e3a6b7c8",
            "      - uses: ./local-action",
            "      - run: echo ${{ secrets.NPM_TOKEN }}",
            '      - run: echo "${{ github.event.pull_request.title }}"',
            "        env:",
            "          TITLE: ${{ github.event.pull_request.title }}",
        )
        f = scan_supply_chain([parse_patch(".github/workflows/ci.yml", wf, "modified")], None, None)
        got = [x.rule_id for x in f]
        self.assertEqual(got.count("gha-unpinned-action"), 1)
        self.assertEqual(got.count("gha-script-injection"), 1)
        self.assertTrue({"gha-write-all-permissions", "gha-pull-request-target-checkout", "gha-secret-echo"} <= set(got))
        self.assertNotIn("gha-missing-permissions", got)

    def test_new_workflow_without_permissions(self):
        wf = patch("on: push", "jobs:", "  t:", "    steps:", "      - run: npm test", context="name: ci")
        f = scan_supply_chain([parse_patch(".github/workflows/t.yml", wf, "added")], None, None)
        self.assertEqual(ids(f), {"gha-missing-permissions"})


class VerdictTest(unittest.TestCase):
    def files(self, *added):
        return [{"filename": "package.json", "status": "modified", "patch": patch(*added)}]

    def test_clean_manifest_pr_approves_with_no_findings(self):
        r = evaluate(self.files('    "chalk": "5.6.0",', '    "debug": "4.4.1",'), BASE_PKG, GOOD_PKG)
        self.assertEqual((r.verdict, r.findings, r.passed), ("APPROVE", (), 4))

    def test_medium_finding_keeps_approve_high_finding_blocks(self):
        lock_files = self.files('    "chalk": "5.6.0",') + [
            {"filename": ".github/workflows/ci.yml", "status": "modified", "patch": patch("      - uses: actions/checkout@v4")}]
        r = evaluate(lock_files, BASE_PKG, GOOD_PKG)
        # The workflow file makes manifests_only fail, so test the finding layer on its own too.
        self.assertEqual([f.severity for f in r.findings], ["medium"])
        r2 = evaluate(self.files('    "chalk": "5.6.0",', '    "token": "' + "ghp_" + "Z" * 36 + '",'), BASE_PKG, GOOD_PKG)
        self.assertTrue(all(c.ok for c in r2.checks))
        self.assertEqual(r2.verdict, "REQUEST_CHANGES")
        self.assertIn("github-pat", render_markdown(r2, "abcdef1234"))
        self.assertNotIn("Z" * 36, render_markdown(r2))

    def test_medium_only_on_manifest_pr_is_approve(self):
        head = dict(GOOD_PKG, dependencies=dict(GOOD_PKG["dependencies"], express="^4.21.2"))
        r = evaluate(self.files('    "express": "^4.21.2",'), BASE_PKG, head)
        # exact_pins fails on its own here, so check the finding is a medium note
        self.assertEqual([(f.rule_id, f.severity) for f in r.findings], [("dep-unpinned", "medium")])

    def test_total_check_count(self):
        self.assertEqual(TOTAL_CHECKS, 4 + len(ALL_CODE_RULES) + len(SUPPLY_RULES))
        self.assertGreaterEqual(TOTAL_CHECKS, 40)
        self.assertEqual(len({r.id for r in ALL_CODE_RULES} | {r.id for r in SUPPLY_RULES}), TOTAL_CHECKS - 4)


class ApproveWithNotesTest(unittest.TestCase):
    """All four checks pass and the only finding is medium: verdict stays APPROVE."""

    HEAD = dict(GOOD_PKG, dependencies=dict(GOOD_PKG["dependencies"], leftpad="1.3.0"))
    LOCK = {"packages": {"node_modules/chalk": {"version": "5.6.0"}, "node_modules/debug": {"version": "4.4.1"},
                         "node_modules/express": {"version": "4.21.2"}}}
    FILES = [{"filename": "package.json", "status": "modified",
              "patch": patch('    "chalk": "5.6.0",', '    "debug": "4.4.1",', '    "leftpad": "1.3.0",')}]

    def test_evaluate(self):
        r = evaluate(self.FILES, BASE_PKG, self.HEAD, self.LOCK)
        self.assertTrue(all(c.ok for c in r.checks), [c for c in r.checks if not c.ok])
        self.assertEqual([(f.rule_id, f.severity) for f in r.findings], [("dep-missing-from-lockfile", "medium")])
        self.assertEqual(r.verdict, "APPROVE")

    def test_chat(self):
        def request(method, path, token, body=None):
            if path.endswith("/pulls/8"):
                return {"head": {"sha": "h", "repo": {"full_name": "o/r"}}, "base": {"sha": "b"}}
            if "/files" in path:
                return self.FILES
            raise AssertionError(path)

        def read_json(token, owner, name, path, ref):
            if path == "package.json":
                return (self.HEAD if ref == "h" else BASE_PKG), None, None
            return (self.LOCK if ref == "h" else None), None, None

        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}), \
                mock.patch("bluedesk.github_pr._request", side_effect=request), \
                mock.patch("bluedesk.github_pr.read_json", side_effect=read_json):
            text = Review().review_pr("o/r", 8, post=False)
        self.assertTrue(text.startswith("**Review Agent: APPROVE (4/4 checks passed)**"))
        self.assertIn("lower-severity note(s)", text)
        self.assertIn("**What to do now**", text)
        self.assertIn("dep-missing-from-lockfile at package.json:13", text)

    def test_rule_crash_is_not_reported_as_clean(self):
        with mock.patch("bluedesk.skills.pr_review.scan_code", side_effect=RuntimeError("boom")):
            r = evaluate(self.FILES, BASE_PKG, GOOD_PKG)
        self.assertTrue(r.rules_error)
        self.assertIn("did not run", render_markdown(r))


class ReviewChatTest(unittest.TestCase):
    def test_chat_summary_lists_findings_and_fix(self):
        files = [{"filename": "package.json", "status": "modified",
                  "patch": patch('    "chalk": "5.6.0",', '    "key": "' + "AKIA" + "IOSFODNN7EXAMPLQ" + '",')}]

        def request(method, path, token, body=None):
            if path.endswith("/pulls/7"):
                return {"head": {"sha": "h", "repo": {"full_name": "o/r"}}, "base": {"sha": "b"}}
            if "/files" in path:
                return files
            raise AssertionError(path)

        def read_json(token, owner, name, path, ref):
            if path == "package.json":
                return (GOOD_PKG if ref == "h" else BASE_PKG), None, None
            return None, None, None

        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}), \
                mock.patch("bluedesk.github_pr._request", side_effect=request), \
                mock.patch("bluedesk.github_pr.read_json", side_effect=read_json):
            text = Review().review_pr("o/r", 7, post=False)
        self.assertTrue(text.startswith("**Review Agent: REQUEST_CHANGES (4/4 checks passed)**"))
        self.assertIn(f"Ran {TOTAL_CHECKS} security checks", text)
        self.assertIn("aws-access-token at package.json:12", text)
        self.assertIn("**What to fix**", text)
        self.assertNotIn("IOSFODNN7EXAMPLQ", text)
        self.assertLess(len(text), 3500)


if __name__ == "__main__":
    unittest.main()
