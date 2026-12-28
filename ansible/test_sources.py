"""Run from ansible/ with /usr/bin/python3 -m unittest -v test_sources."""
import unittest
from library.pfa_sources import complete


class Sources(unittest.TestCase):
    def test_preserve_and_repeat(self):
        text = "<ossec_config><!-- /test --></ossec_config>\n<ossec_config/>"
        sources = {"/test": "json", "journald": "journald"}
        result, added = complete(text, sources)
        self.assertEqual(added, list(sources))
        self.assertIn("<!-- /test -->", result)
        self.assertIn("^pvedaemon$", result)
        self.assertEqual(complete(result, sources), (result, []))

    def test_duplicate(self):
        block = "<localfile><location>/test</location><log_format>json</log_format></localfile>"
        with self.assertRaises(ValueError):
            complete("<ossec_config>" + block * 2 + "</ossec_config>", {"/test": "json"})

    def test_conflict(self):
        text, _ = complete("<ossec_config></ossec_config>", {"/test": "syslog"})
        with self.assertRaises(ValueError):
            complete(text, {"/test": "json"})
