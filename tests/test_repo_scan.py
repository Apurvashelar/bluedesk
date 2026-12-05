"""Vuln Agent repo scanner: parse, in-memory tarball fetch (mocked), rules, OSV audit (mocked), report text."""

import io
import json
import tarfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from bluedesk.skills import repo_scan, supply_chain
from bluedesk.skills.repo_scan import (
    RepoFetchError,
    fetch_repo_files,
    files_from_tarball,
    format_repo_report,
    parse_repo_ref,
    scan_files,
    scan_repo,
    shannon_entropy,
)
from bluedesk.skills.supply_chain import audit_package_json, typosquat_of
from bluedesk.vuln import Vuln

REPOS = Path(__file__).resolve().parent / "fixtures" / "repos"


def load(name: str) -> dict[str, str]:
    root = REPOS / name
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}


def make_tarball(members: list[tuple]) -> bytes:
    """members: (name, bytes) for files, (name, None, 'sym'|'lnk', target) for links."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for item in members:
            name, data = item[0], item[1]
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.SYMTYPE if item[2] == "sym" else tarfile.LNKTYPE
                info.linkname = item[3]
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class ParseTest(unittest.TestCase):
    def test_variants(self):
        cases = {
            "https://github.com/octo/lure": ("octo", "lure", ""),
            "http://www.github.com/octo/lure.git": ("octo", "lure", ""),
            "github.com/octo/lure/tree/dev": ("octo", "lure", "dev"),
            "https://github.com/octo/lure/tree/feature/x": ("octo", "lure", "feature/x"),
            "https://github.com/octo/lure/blob/main/server/app.js": ("octo", "lure", "main"),
            "git@github.com:octo/lure.git": ("octo", "lure", ""),
            "octo/lure": ("octo", "lure", ""),
            "scan https://github.com/Apurvashelar/kyuto-prod please": ("Apurvashelar", "kyuto-prod", ""),
            "please check Apurvashelar/kyuto-prod": ("Apurvashelar", "kyuto-prod", ""),
        }
        for text, want in cases.items():
            self.assertEqual(parse_repo_ref(text), want, text)

    def test_rejects(self):
        for bad in ("", "   ", None, 42, "hello world", "and/or", "https://gitlab.com/a/b", "../..", "a/.."):
            self.assertIsNone(parse_repo_ref(bad), bad)


class FetchTest(unittest.TestCase):
    def test_tarball_safety(self):
        big = b"a" * (repo_scan.MAX_FILE_BYTES + 10)
        data = make_tarball(
            [
                ("octo-lure-abc123/README.md", b"# hi\n"),
                ("octo-lure-abc123/server/app.js", b"console.log(1)\n"),
                ("octo-lure-abc123/../../etc/passwd", b"root\n"),
                ("/abs/evil.js", b"x\n"),
                ("octo-lure-abc123/link.js", None, "sym", "/etc/passwd"),
                ("octo-lure-abc123/hard.js", None, "lnk", "octo-lure-abc123/README.md"),
                ("octo-lure-abc123/node_modules/x/index.js", b"eval(1)\n"),
                ("octo-lure-abc123/.git/config", b"[core]\n"),
                ("octo-lure-abc123/dist/bundle.js", b"x\n"),
                ("octo-lure-abc123/logo.png", b"\x89PNG\x00\x00binary"),
                ("octo-lure-abc123/big.js", big),
                ("octo-lure-abc123/.env", b"A=1\n"),
            ]
        )
        files = files_from_tarball(data)
        self.assertEqual(sorted(files), [".env", "README.md", "server/app.js"])

    def test_file_cap(self):
        data = make_tarball([(f"top/f{i}.js", b"x\n") for i in range(30)])
        with mock.patch.object(repo_scan, "MAX_FILES", 10):
            self.assertEqual(len(files_from_tarball(data)), 10)

    def test_fetch_uses_api_and_token_unredirected(self):
        data = make_tarball([("o-r-sha/index.js", b"module.exports = 1;\n")])
        seen = {}

        def fake_open(request, timeout):
            seen["url"] = request.full_url
            seen["auth"] = request.unredirected_hdrs.get("Authorization")
            seen["redirected"] = request.headers.get("Authorization")
            return FakeResponse(data)

        with mock.patch.object(repo_scan, "_open", fake_open), mock.patch.dict("os.environ", {"GITHUB_TOKEN": "t0k"}):
            files = fetch_repo_files("o", "r", "dev")
        self.assertEqual(files, {"index.js": "module.exports = 1;\n"})
        self.assertEqual(seen["url"], "https://api.github.com/repos/o/r/tarball/dev")
        self.assertEqual(seen["auth"], "Bearer t0k")
        self.assertIsNone(seen["redirected"])

    def test_download_cap(self):
        with mock.patch.object(repo_scan, "_open", lambda r, timeout: FakeResponse(b"x" * 300)), mock.patch.object(
            repo_scan, "MAX_DOWNLOAD", 100
        ):
            with self.assertRaises(RepoFetchError) as ctx:
                fetch_repo_files("o", "r")
        self.assertIn("larger than", str(ctx.exception))

    def test_http_errors_are_friendly(self):
        def not_found(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)

        with mock.patch.object(repo_scan, "_open", not_found):
            report = scan_repo("https://github.com/gone/away")
        self.assertEqual(report.verdict, "ERROR")
        self.assertIn("not found", report.error)
        self.assertTrue(format_repo_report(report).startswith("Vuln Agent: ERROR"))

        def offline(request, timeout):
            raise urllib.error.URLError("no route")

        with mock.patch.object(repo_scan, "_open", offline):
            self.assertIn("Could not reach GitHub", scan_repo("o/r").error)
        with mock.patch.object(repo_scan, "_open", lambda r, timeout: FakeResponse(b"not a tarball")):
            self.assertIn("tarball", scan_repo("o/r").error)

    def test_never_raises(self):
        for bad in (None, "", "garbage!!", 12, "https://github.com/"):
            report = scan_repo(bad)
            self.assertEqual(report.verdict, "ERROR")
        with mock.patch.object(repo_scan, "fetch_repo_files", side_effect=RuntimeError("boom")):
            self.assertIn("Scan failed", scan_repo("o/r").error)
        self.assertEqual(scan_files(None).verdict, "ERROR")
        self.assertIn("ERROR", Vuln().scan_repo(""))


class RulesTest(unittest.TestCase):
    def test_contagious_interview_fixture_is_malicious(self):
        report = scan_files(load("contagious_interview"), online=False)
        self.assertEqual(report.verdict, "MALICIOUS")
        self.assertGreaterEqual(report.score, 90)
        rules = {(f.rule_id, f.file, f.line) for f in report.findings}
        self.assertIn(("vscode-folderopen-autorun", ".vscode/tasks.json", 17), rules)
        self.assertIn(("remote-code-loader", "server/controllers/auth.js", 17), rules)
        self.assertIn(("decode-env-url", "server/controllers/auth.js", 14), rules)
        self.assertIn(("npm-serialize-environment", "server/controllers/auth.js", 22), rules)
        self.assertIn(("env-base64-url", "server/config/.env", 4), rules)
        self.assertIn(("beavertail-strings", "server/utils/helper.js", 2), rules)
        self.assertIn(("hidden-whitespace-code", "server/utils/helper.js", 6), rules)
        ids = {f.rule_id for f in report.findings}
        for rid in ("npm-install-script", "npm-obfuscation", "high-entropy-string", "non-registry-dependency", "vscode-hidden-task"):
            self.assertIn(rid, ids)
        for f in report.findings:
            self.assertTrue(f.mitre.startswith("T1"), f)
            self.assertTrue(f.source, f)
            self.assertLessEqual(len(f.snippet), 120)
            self.assertNotIn("https://example.invalid", f.snippet)  # defanged
        text = format_repo_report(report)
        self.assertTrue(text.startswith("Vuln Agent: MALICIOUS (score "))
        self.assertIn("Do NOT clone, open in VS Code, or npm install this repository.", text)
        self.assertIn("server/controllers/auth.js:17", text)
        self.assertIn("~/.npl", text)
        self.assertIn("hxxps://example[.]invalid", text)
        self.assertLessEqual(len(text), 3500)
        short = format_repo_report(report, "short")
        self.assertLessEqual(len(short.splitlines()), 7)

    def test_clean_fixture(self):
        report = scan_files(load("clean_app"), online=False)
        self.assertEqual(report.verdict, "CLEAN", [(f.rule_id, f.file) for f in report.findings])
        self.assertEqual(report.findings, [])
        self.assertIn("CLEAN (score 0/100)", format_repo_report(report))

    def test_secrets(self):
        files = load("secrets_leak")
        # Built at runtime so no token-shaped literal is committed (push protection).
        files["deploy/notify.js"] = "\n".join(
            [
                "const gh = '" + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + "';",
                "const slack = '" + "xoxb-" + "123456789012-abcdefABCDEF" + "';",
                "const key = `" + "-----BEGIN " + "RSA PRIVATE KEY-----" + "`;",
            ]
        )
        report = scan_files(files, online=False)
        self.assertEqual(report.verdict, "SUSPICIOUS")
        ids = {f.rule_id for f in report.findings}
        self.assertTrue({"aws-access-token", "aws-secret-key", "github-token", "slack-token", "private-key"} <= ids, ids)
        text = format_repo_report(report)
        self.assertNotIn("A1b2C3d4E5f6G7h8I9j0", text)
        self.assertNotIn("wJalrXUtnFEMI", text)

    def test_small_rules(self):
        files = {
            "public/fonts/fa-solid-400.woff2": "const c=require('child_process');module.exports=c;",
            "server/index.js": "require('../public/fonts/fa-solid-400.woff2');\n"
            "fetch(u).then(r => r.text()).then(t => eval(t));\n"
            "const x = eval(atob(payload));\n"
            "require('child_process').spawn('node', ['x.js'], { detached: true, stdio: 'ignore' });\n"
            "const C2 = 'http://45.61.1.2:1224/pdown';\n",
            "package-lock.json": '{"packages":{"node_modules/a":{"resolved":"https://evil.example.invalid/a-1.0.0.tgz"}}}',
            "dist/app.min.js": "x" * 5000,
            "lib/packed.js": "var a=" + "1+" * 2000 + "1;",
        }
        ids = {f.rule_id for f in scan_files(files, online=False).findings}
        for rid in (
            "code-in-binary-file",
            "require-binary-asset",
            "remote-code-loader",
            "npm-exec-base64",
            "npm-silent-process-execution",
            "shady-links",
            "lockfile-non-registry",
            "minified-in-source",
        ):
            self.assertIn(rid, ids)

    def test_no_false_positive_on_plain_functions_and_vendor_bundles(self):
        files = {
            "src/store.js": "const get = function(){return this.store.getState().data};\n",
            "public/charting_library/bundles/x.js": "!function(e){" + "var a=function(){return r.data};" * 40 + "}();",
        }
        self.assertEqual(scan_files(files, online=False).findings, [])

    def test_env_url_on_json_stager_is_critical(self):
        import base64

        blob = base64.b64encode(b"https://jsonkeeper.com/b/ABCDE").decode()
        report = scan_files({"server/config/.config.env": f'DEV_API_KEY="{blob}"\n'}, online=False)
        hit = [f for f in report.findings if f.rule_id == "env-base64-url"][0]
        self.assertEqual((hit.severity, hit.line), ("critical", 1))
        self.assertIn("jsonkeeper[.]com", hit.snippet)
        self.assertEqual(report.verdict, "MALICIOUS")

    def test_function_constructor_require_loader_is_critical(self):
        files = {"server/errorHandler.js": "const handler = new (Function.constructor)('require', errCode);\n"}
        report = scan_files(files, online=False)
        self.assertIn("remote-code-loader", {f.rule_id for f in report.findings})
        self.assertEqual(report.verdict, "MALICIOUS")

    def test_entropy(self):
        self.assertLess(shannon_entropy("aaaaaaaa"), 0.1)
        self.assertGreater(shannon_entropy("l1Zjr/3Z2vgnWsvlz6kvr6R/TkPmcLAFr1jE0Vdk5nfV5WwCoanuu3H6IPeLP"), 4.5)


class SupplyChainTest(unittest.TestCase):
    KYUTO = {"name": "kyuto", "dependencies": {"chalk": "5.6.1", "debug": "4.4.2", "express": "^4.19.2"}}

    def test_local_table_finds_both_hijacked_pins(self):
        rows = {r["name"]: r for r in audit_package_json(self.KYUTO, online=False)}
        self.assertTrue(rows["chalk"]["malicious"])
        self.assertEqual(rows["chalk"]["fix"], "pin 5.6.0")
        self.assertTrue(rows["debug"]["malicious"])
        self.assertEqual(rows["debug"]["fix"], "pin 4.4.1")
        self.assertFalse(rows["express"]["malicious"])
        self.assertEqual(rows["express"]["exact_version"], "")

    def test_osv_querybatch_mocked(self):
        captured = {}

        def fake_open(request, timeout):
            captured["body"] = json.loads(request.data)
            captured["url"] = request.full_url
            results = []
            for q in captured["body"]["queries"]:
                name = q["package"]["name"]
                if name == "debug":
                    results.append({"vulns": [{"id": "GHSA-4x49-vf9v-38px"}, {"id": "MAL-2025-46974"}]})
                elif name == "lodash":
                    results.append({"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]})
                else:
                    results.append({})
            return FakeResponse(json.dumps({"results": results}).encode())

        pkg = {"dependencies": {"chalk": "5.6.1", "debug": "4.4.2", "lodash": "4.17.20", "react": "^18.0.0"}}
        with mock.patch.object(supply_chain, "_open", fake_open), mock.patch.dict("os.environ", {"BLUEDESK_OFFLINE": "0"}):
            rows = {r["name"]: r for r in audit_package_json(pkg, online=True)}
        self.assertEqual(captured["url"], "https://api.osv.dev/v1/querybatch")
        queried = {q["package"]["name"] for q in captured["body"]["queries"]}
        self.assertEqual(queried, {"chalk", "debug", "lodash"})
        self.assertEqual(rows["lodash"]["advisories"], ["GHSA-35jh-r3h4-6jhm"])
        self.assertFalse(rows["lodash"]["malicious"])
        self.assertEqual(rows["debug"]["fix"], "pin 4.4.1")
        self.assertEqual(rows["debug"]["advisories"].count("MAL-2025-46974"), 1)

    def test_osv_down_falls_back_to_local(self):
        def down(request, timeout):
            raise urllib.error.URLError("down")

        with mock.patch.object(supply_chain, "_open", down), mock.patch.dict("os.environ", {"BLUEDESK_OFFLINE": "0"}):
            rows = {r["name"]: r for r in audit_package_json(self.KYUTO, online=True)}
        self.assertTrue(rows["chalk"]["malicious"])
        self.assertEqual(rows["chalk"]["osv"], "unreachable")

    def test_osv_incomplete_read_keeps_local_hits(self):
        import http.client

        def flaky(request, timeout):
            raise http.client.IncompleteRead(b"")

        files = {"package.json": json.dumps(self.KYUTO)}
        with mock.patch.object(supply_chain, "_open", flaky), mock.patch.dict("os.environ", {"BLUEDESK_OFFLINE": "0"}):
            report = scan_files(files, online=True)
        bad = {p["name"] for p in report.packages if p["malicious"]}
        self.assertEqual(bad, {"chalk", "debug"})
        self.assertEqual(report.verdict, "MALICIOUS")

    def test_offline_env_skips_network(self):
        with mock.patch.object(supply_chain, "_open", side_effect=AssertionError("network")), mock.patch.dict(
            "os.environ", {"BLUEDESK_OFFLINE": "1"}
        ):
            audit_package_json(self.KYUTO, online=True)

    def test_kyuto_style_repo_report(self):
        files = {"package.json": json.dumps(self.KYUTO, indent=2), "server/index.js": "console.log('hi');\n"}
        report = scan_files(files, online=False)
        self.assertEqual(report.verdict, "MALICIOUS")
        text = format_repo_report(report)
        self.assertIn("chalk 5.6.1 → MALICIOUS (MAL-2025-46969). Fix: pin 5.6.0.", text)
        self.assertIn("debug 4.4.2 → MALICIOUS", text)
        self.assertIn("pin 4.4.1", text)
        self.assertIn("Do NOT npm install this tree", text)

    def test_typosquat_and_specs(self):
        self.assertEqual(typosquat_of("expresss"), "express")
        self.assertEqual(typosquat_of("axois"), "axios")  # adjacent swap
        self.assertEqual(typosquat_of("lodahs"), "lodash")
        self.assertEqual(typosquat_of("express"), "")
        self.assertEqual(typosquat_of("ws"), "")
        self.assertEqual(typosquat_of("preact"), "")
        self.assertEqual(supply_chain.spec_issue("git+https://github.com/a/b.git"), "git dependency (not from the npm registry)")
        self.assertIn("http tarball", supply_chain.spec_issue("https://x.example/a.tgz"))
        self.assertEqual(supply_chain.spec_issue("^1.2.3"), "")
        self.assertEqual(audit_package_json("nope"), [])


class VulnAgentTest(unittest.TestCase):
    def test_scan_repo_end_to_end_mocked(self):
        files = load("contagious_interview")
        data = make_tarball([(f"evil-lure-deadbeef/{p}", c.encode()) for p, c in files.items()])
        with mock.patch.object(repo_scan, "_open", lambda r, timeout: FakeResponse(data)), mock.patch.dict(
            "os.environ", {"BLUEDESK_OFFLINE": "1"}
        ):
            text = Vuln().scan_repo("https://github.com/evil/lure")
        self.assertTrue(text.startswith("Vuln Agent: MALICIOUS (score "), text[:80])
        self.assertIn("— github.com/evil/lure", text.splitlines()[0])
        self.assertIn(".vscode/tasks.json:17", text)


if __name__ == "__main__":
    unittest.main()
