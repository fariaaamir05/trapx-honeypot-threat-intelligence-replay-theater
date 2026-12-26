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


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        app.config["DB"] = os.path.join(self.folder.name, "r.db")
        load(app.config["DB"])

    def tearDown(self):
        self.folder.cleanup()

    def test_report_has_sections_and_sample_warning(self):
        page = app.test_client().get("/session/SAMPLE-01/report").data
        for text in (b"SAMPLE session", b"synthetic sample", b"T1105", b"192.0.2.10", b"Timeline"):
            self.assertIn(text, page)

    def test_unknown_session(self):
        self.assertEqual(app.test_client().get("/session/nope/report").status_code, 404)


if __name__ == "__main__":
    unittest.main()
