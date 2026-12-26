import json
import os
import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "web"))
from app import app
from ttylog import to_cast


def record(direction, data, second):
    return struct.pack("<iLiiLL", 3, 0, len(data), direction, second, 0) + data


class TtyTest(unittest.TestCase):
    def test_converts_output_only(self):
        data = record(2, b"$ ", 10) + record(1, b"typed", 11) + record(2, b"pi\n", 12)
        lines = [json.loads(x) for x in to_cast(data + b"broken").splitlines()]
        self.assertEqual(lines[1:], [[0.0, "o", "$ "], [2.0, "o", "pi\r\n"]])

    def test_route_serves_only_hash_named_files(self):
        with tempfile.TemporaryDirectory() as folder:
            app.config["TTY"] = folder
            app.config["DB"] = os.path.join(folder, "t.db")
            Path(folder, "a" * 64).write_bytes(record(2, b"hello", 1))
            db = sqlite3.connect(app.config["DB"])
            db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, session_id TEXT,"
                       " timestamp TEXT, raw_json TEXT)")
            for sid, name in (("good", "a" * 64), ("bad", "../t.db")):
                event = {"eventid": "cowrie.log.closed", "shasum": name}
                db.execute("INSERT INTO events(session_id,timestamp,raw_json) VALUES(?,?,?)",
                           (sid, "1", json.dumps(event)))
            db.commit()
            db.close()
            client = app.test_client()
            self.assertIn(b"hello", client.get("/session/good/cast").data)
            self.assertEqual(client.get("/session/bad/cast").status_code, 404)


if __name__ == "__main__":
    unittest.main()
