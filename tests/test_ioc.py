"""Static repo IOC and offline phishing verdict. Neither test clones or runs a target."""

import os
import unittest
from pathlib import Path

os.environ["BLUEDESK_OFFLINE"] = "1"

from bluedesk.lead import Session, handle_text  # noqa: E402
from bluedesk.logic import check_email, scan_repo_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "tests" / "fixtures" / "react-fe-exam" / ".vscode" / "tasks.json"
EMAIL = ROOT / "tests" / "fixtures" / "verify-account.eml"


class RepoIocTest(unittest.TestCase):
    def test_tasks_json_is_critical_and_decodes_the_stager(self):
        verdict = scan_repo_source({".vscode/tasks.json": TASKS.read_text()})
        self.assertEqual(verdict.verdict, "CRITICAL")
        rules = {hit.rule for hit in verdict.hits}
        self.assertIn("runOn:folderOpen with a shell or node command", rules)
        self.assertIn("node -e or --eval with an inline network fetch", rules)
        self.assertIn("new Function or eval over Buffer.from base64", rules)
        self.assertIn("base64 blob decodes to an http(s) URL", rules)
        self.assertIn("hidden task (hide:true or reveal:never)", rules)
        self.assertIn("known stager host", rules)
        self.assertTrue(any(hit.label == "eslint-check" and hit.file.endswith("tasks.json") for hit in verdict.hits))
        self.assertIn("https://www.jsonkeeper.com/b/QJZCG", verdict.decoded_urls)
        self.assertIn("Delete .vscode/tasks.json", verdict.remediation)

    def test_a_normal_task_is_not_critical(self):
        clean = """
        {
          "version": "2.0.0",
          "tasks": [
            {"label": "build", "type": "shell", "command": "npm run build"}
          ]
        }
        """
        verdict = scan_repo_source({".vscode/tasks.json": clean})
        self.assertEqual(verdict.verdict, "clean")
        self.assertEqual(verdict.hits, ())

    def test_spoofed_mail_is_malicious_offline(self):
        verdict = check_email(EMAIL.read_text())
        self.assertEqual(verdict.verdict, "malicious")
        self.assertIn("paypa1.com", verdict.sender)
        self.assertIn("http://testsafebrowsing.appspot.com/s/phishing.html", verdict.urls)
        self.assertTrue(all(not source.called for source in verdict.links.sources))
        text, done = handle_text(Session(), "check email")
        self.assertIn("Phish Agent: malicious", text)
        self.assertIn("VirusTotal Public API: not called", text)
        self.assertTrue(done)
        text, done = handle_text(Session(), "scan repo")
        self.assertIn("Vuln Agent: CRITICAL", text)
        self.assertIn("eslint-check", text)
        self.assertNotIn("I am authorized", text)
        self.assertTrue(done)


if __name__ == "__main__":
    unittest.main()
