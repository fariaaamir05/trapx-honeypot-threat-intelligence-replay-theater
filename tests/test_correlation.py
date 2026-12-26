import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
sys.path.insert(0, str(ROOT / "sample"))
from app import app, origin_of
from load_samples import load


class CorrelationTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        app.config["DB"] = os.path.join(self.folder.name, "c.db")
        load(app.config["DB"])
        self.client = app.test_client()

    def tearDown(self):
        self.folder.cleanup()

    def test_indicator_page_lists_its_sessions(self):
        page = self.client.get("/indicator?type=ip&value=192.0.2.10").data
        self.assertIn(b"SAMPLE-01", page)
        self.assertNotIn(b"SAMPLE-02", page)
        self.assertIn(b"synthetic sample", page)

    def test_unknown_indicator(self):
        self.assertEqual(self.client.get("/indicator?type=ip&value=x").status_code, 404)

    def test_origin_labels(self):
        self.assertEqual(origin_of("abc", "172.18.0.1"), "controlled test")
        self.assertEqual(origin_of("abc", "8.8.8.8"), "live capture")
        self.assertEqual(origin_of("abc", None), "unknown")
        self.assertEqual(origin_of("SAMPLE-01", "8.8.8.8"), "synthetic sample")


if __name__ == "__main__":
    unittest.main()
