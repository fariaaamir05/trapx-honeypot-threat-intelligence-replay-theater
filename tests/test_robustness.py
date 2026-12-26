import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
from app import app


class RobustnessTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.folder.name, "empty.db")
        app.config["DB"] = self.db

    def tearDown(self):
        self.folder.cleanup()

    def test_pages_work_with_empty_database(self):
        client = app.test_client()
        for page in ("/", "/dashboard", "/iocs", "/blocklist.csv"):
            self.assertEqual(client.get(page).status_code, 200, page)
        self.assertEqual(client.get("/session/x").status_code, 404)

    def test_scripts_explain_missing_data(self):
        for script in ("ingestion/ingest.py", "ingestion/reconstruct.py",
                       "enrichment/worker.py", "enrichment/geoip.py"):
            result = subprocess.run([sys.executable, str(ROOT / script)], cwd=self.folder.name,
                                    env={**os.environ, "TRAPX_DB": self.db},
                                    capture_output=True, text=True)
            self.assertNotIn("Traceback", result.stderr, script)

    def test_schema_file_is_valid(self):
        db = sqlite3.connect(":memory:")
        db.executescript((ROOT / "ingestion" / "schema.sql").read_text())
        db.close()


if __name__ == "__main__":
    unittest.main()
