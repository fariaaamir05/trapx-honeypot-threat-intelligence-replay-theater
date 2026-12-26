import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ingestion"))
import watch


class WatchTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.cwd = Path(self.folder.name)
        self.log = self.cwd / "data" / "log" / "cowrie.json"
        self.log.parent.mkdir(parents=True)
        shutil.copy(ROOT / "sample" / "cowrie.json", self.log)
        self.env = mock.patch.dict(os.environ, {"TRAPX_DB": str(self.cwd / "t.db")})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.folder.cleanup()

    def count(self):
        with closing(sqlite3.connect(self.cwd / "t.db")) as db:
            return db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def test_new_events_once_only(self):
        self.assertTrue(watch.cycle(self.cwd, enrich=False))
        self.assertFalse(watch.cycle(self.cwd, enrich=False))
        self.assertEqual(self.count(), 5)

    def test_nothing_lost_when_log_rotates(self):
        lines = self.log.read_bytes().splitlines(keepends=True)
        self.log.write_bytes(b"".join(lines[:2]))
        watch.cycle(self.cwd, enrich=False)
        with self.log.open("ab") as f:
            f.write(b"".join(lines[2:4]))  # written after the last read
        self.log.rename(self.log.with_name("cowrie.json.2026-12-26"))
        self.log.write_bytes(lines[4])
        watch.cycle(self.cwd, enrich=False)
        self.assertEqual(self.count(), 5)


if __name__ == "__main__":
    unittest.main()
