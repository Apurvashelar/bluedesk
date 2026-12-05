"""Threat Intel Agent: OSV when the network works, local IOC set otherwise."""

import json
import os
import unittest
from unittest import mock

from bluedesk.intel import Intel
from bluedesk.lead import Session, handle_text


class _Body:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode()

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class IntelTest(unittest.TestCase):
    def setUp(self):
        self._offline = os.environ.get("BLUEDESK_OFFLINE")

    def tearDown(self):
        if self._offline is None:
            os.environ.pop("BLUEDESK_OFFLINE", None)
        else:
            os.environ["BLUEDESK_OFFLINE"] = self._offline

    def test_osv_debug_returns_the_mal_id(self):
        os.environ["BLUEDESK_OFFLINE"] = "0"
        payload = {
            "vulns": [
                {
                    "id": "MAL-2025-46974",
                    "aliases": ["GHSA-4x49-vf9v-38px"],
                    "summary": "Malicious code in debug.",
                }
            ]
        }
        with mock.patch("bluedesk.intel.urllib.request.urlopen", return_value=_Body(payload)) as opened:
            text, done = handle_text(Session(), "intel debug@4.4.2")
        self.assertTrue(done)
        self.assertIn("Threat Intel Agent:", text)
        self.assertIn("MAL-2025-46974", text)
        self.assertIn("GHSA-4x49-vf9v-38px", text)
        self.assertIn("source: osv", text)
        self.assertIn("known-bad", text)
        self.assertEqual(opened.call_args.args[0].full_url, "https://api.osv.dev/v1/query")
        body = json.loads(opened.call_args.args[0].data.decode())
        self.assertEqual(body["package"], {"name": "debug", "ecosystem": "npm"})
        self.assertEqual(body["version"], "4.4.2")

    def test_defanged_local_url_is_known_bad(self):
        text = Intel().lookup("hxxp://testsafebrowsing.appspot.com/s/phishing.html")
        self.assertIn("Threat Intel Agent:", text)
        self.assertIn("known-bad", text)
        self.assertIn("source: local", text)
        self.assertIn("hxxp://", text)
        self.assertIn("[.]", text)
        self.assertNotIn("http://", text)

    def test_unknown_domain_is_no_match(self):
        text = Intel().lookup("unknown.example")
        self.assertIn("no match", text)
        self.assertIn("source: local", text)
        self.assertNotIn("known-bad", text)
        self.assertIn("unknown[.]example", text)


if __name__ == "__main__":
    unittest.main()
