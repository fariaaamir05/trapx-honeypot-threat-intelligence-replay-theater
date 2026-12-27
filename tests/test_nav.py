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


class NavTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        app.config["DB"] = os.path.join(self.folder.name, "n.db")

    def tearDown(self):
        self.folder.cleanup()

    def test_theater_opens_a_session_directly(self):
        load(app.config["DB"])
        page = app.test_client().get("/replay", follow_redirects=True).data
        self.assertIn(b"<select onchange", page)
        self.assertIn(b"SAMPLE-03", page)

    def test_theater_with_no_sessions(self):
        self.assertEqual(app.test_client().get("/replay").status_code, 302)


if __name__ == "__main__":
    unittest.main()
