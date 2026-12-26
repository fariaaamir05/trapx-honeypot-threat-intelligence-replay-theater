import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "enrichment"))
import otx


class OtxTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE session_indicators(session_id TEXT, type TEXT, indicator TEXT)")
        self.db.execute("CREATE TABLE indicators(indicator TEXT, type TEXT, source TEXT)")
        for kind, value in (("ip", "172.18.0.1"), ("hash", "abc"), ("url", "http://s.invalid/x")):
            self.db.execute("INSERT INTO session_indicators VALUES('s',?,?)", (kind, value))
        self.db.execute("INSERT INTO indicators VALUES('http://s.invalid/x','url','sample data')")
        self.calls = []

    def tearDown(self):
        self.db.close()

    def fake(self, kind, value, key):
        self.calls.append(value)
        return 3

    def test_skips_private_and_sample_and_caches(self):
        otx.enrich(self.db, "k", self.fake)
        otx.enrich(self.db, "k", self.fake)
        self.assertEqual(self.calls, ["abc"])

    def test_failure_is_not_cached(self):
        def broken(*args):
            raise OSError("offline")
        otx.enrich(self.db, "k", broken)
        otx.enrich(self.db, "k", self.fake)
        self.assertEqual(self.calls, ["abc"])


if __name__ == "__main__":
    unittest.main()
