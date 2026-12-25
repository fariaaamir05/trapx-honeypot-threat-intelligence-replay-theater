
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
import tempfile
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
INGEST_SCRIPT = PROJECT / "ingestion" / "ingest.py"
SAMPLE_LOG = PROJECT / "sample" / "cowrie.json"


class IngestionTests(unittest.TestCase):

    def test_repeated_ingestion_does_not_duplicate_events(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db_path = Path(temp_dir) / "test.db"

            env = os.environ.copy()
            env["TRAPX_DB"] = str(db_path)

            for expected in ("ingested 5 new events", "ingested 0 new events"):
                result = subprocess.run(
                    [sys.executable, str(INGEST_SCRIPT), str(SAMPLE_LOG)],
                    cwd=temp_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)

            with closing(sqlite3.connect(db_path)) as db:
                count = db.execute(
                    "SELECT COUNT(*) FROM events"
                ).fetchone()[0]

            self.assertEqual(count, 5)


if __name__ == "__main__":
    unittest.main()
