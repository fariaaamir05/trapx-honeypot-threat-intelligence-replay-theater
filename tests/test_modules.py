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

PAGES = ("/live", "/mitre", "/reports", "/health")


class ModulesTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        app.config["DB"] = os.path.join(self.folder.name, "m.db")
        app.config["LOG"] = os.path.join(self.folder.name, "missing.json")
        self.client = app.test_client()

    def tearDown(self):
        self.folder.cleanup()

    def test_pages_work_when_empty(self):
        for page in PAGES:
            self.assertEqual(self.client.get(page).status_code, 200, page)

    def test_pages_with_data(self):
        load(app.config["DB"])
        self.assertIn(b"T1105", self.client.get("/mitre").data)
        self.assertIn(b"SAMPLE-02/report", self.client.get("/reports").data)
        self.assertNotIn(b"SAMPLE-02", self.client.get("/live").data)


if __name__ == "__main__":
    unittest.main()
