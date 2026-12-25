import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "enrichment"))
import worker


class EnrichmentTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.calls = []

    def tearDown(self):
        self.db.close()

    def fake(self, kind, value):
        self.calls.append(value)
        return "abuseipdb", (90, "country=XX", "malicious")

    def test_second_lookup_uses_cache(self):
        first = worker.enrich(self.db, "ip", "8.8.8.8", self.fake)
        second = worker.enrich(self.db, "ip", "8.8.8.8", self.fake)
        self.assertEqual((first[1], second[1], len(self.calls)), (False, True, 1))

    def test_private_ip_is_never_sent(self):
        row, _ = worker.enrich(self.db, "ip", "172.18.0.1", self.fake)
        self.assertEqual((row[3], self.calls), ("skipped", []))


if __name__ == "__main__":
    unittest.main()
