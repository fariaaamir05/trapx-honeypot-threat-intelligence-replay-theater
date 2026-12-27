import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "web"), str(ROOT / "ingestion")]
import app as web
import watch


class LiveTest(unittest.TestCase):
    def test_open_session_shows_until_it_closes(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "data" / "log" / "cowrie.json"
            log.parent.mkdir(parents=True)
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")

            def write(kind, **extra):
                with log.open("a") as f:
                    f.write(json.dumps({"eventid": "cowrie." + kind, "session": "abc",
                                        "timestamp": now, **extra}) + "\n")

            database = str(Path(folder) / "t.db")
            web.app.config.update(DB=database, HEARTBEAT=str(Path(folder) / "none"))
            client = web.app.test_client()
            with mock.patch.dict(os.environ, {"TRAPX_DB": database}):
                write("session.connect", src_ip="192.168.1.50")
                watch.cycle(Path(folder), enrich=False)
                page = client.get("/live").data
                self.assertIn(b"192.168.1.50", page)
                self.assertIn(b"stopped", page)
                write("session.closed")
                watch.cycle(Path(folder), enrich=False)
                self.assertIn(b"Nobody is connected", client.get("/live").data)


if __name__ == "__main__":
    unittest.main()
