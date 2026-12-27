import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
sys.path.insert(0, str(ROOT / "sample"))
from app import app
from load_samples import load


class RestyledPagesTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        app.config["DB"] = os.path.join(self.folder.name, "p.db")
        load(app.config["DB"])
        self.client = app.test_client()

    def tearDown(self):
        self.folder.cleanup()

    def test_mitre_marks_critical_techniques(self):
        page = self.client.get("/mitre").data
        self.assertIn(b"T1003.008", page)
        self.assertIn(b"v-malicious", page)

    def test_reports_show_severity(self):
        page = self.client.get("/reports").data
        for text in (b"Critical", b"Suspicious", b"SAMPLE-03/report"):
            self.assertIn(text, page)


if __name__ == "__main__":
    unittest.main()
