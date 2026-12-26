import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
sys.path.insert(0, str(ROOT / "sample"))
from app import app, event_stats
from load_samples import load


class ChartsTest(unittest.TestCase):
    def test_counts_match_the_database(self):
        with tempfile.TemporaryDirectory() as folder:
            app.config["DB"] = os.path.join(folder, "c.db")
            load(app.config["DB"])
            with app.app_context():
                data = {c["id"]: dict(c["data"]) for c in event_stats()}
            self.assertEqual(data["logins"], {"Failed": 3, "Successful": 3})
            self.assertEqual(data["users"], {"root": 3, "pi": 3})
            self.assertEqual(data["types"]["command.input"], 3)
            self.assertEqual(app.test_client().get("/dashboard").status_code, 200)


if __name__ == "__main__":
    unittest.main()
