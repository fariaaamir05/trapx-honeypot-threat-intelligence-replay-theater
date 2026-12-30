import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ingestion"))
sys.path.insert(0, str(ROOT / "web"))
import watch
from correlate import correlate, timeline

CONNECT = json.dumps({"eventid": "cowrie.session.connect", "session": "s", "src_ip": "10.0.0.2",
                      "src_port": 5000, "timestamp": "2026-12-28T20:00:20Z"})
WINDOWS = {"timestamp": "2026-12-28 20:00:00.000", "image": r"C:\a\ssh.exe",
           "src_ip": "10.0.0.2", "src_port": "5000", "process_guid": "g"}
PROCESS = {"timestamp": "2026-12-28 19:59:59.000", "process_guid": "g",
           "command_line": "ssh -p 2222 pi@kali", "parent_image": r"C:\a\powershell.exe"}


class NexTraceTest(unittest.TestCase):
    def test_ssh_line_matches_before_flow_and_clock_is_flagged(self):
        ssh = json.dumps({"event_type": "ssh", "flow_id": 1, "src_ip": "10.0.0.2",
                          "src_port": 5000, "dest_port": 2222,
                          "timestamp": "2026-12-28T15:00:20.100000-0500"})
        match = correlate([CONNECT], [ssh], [WINDOWS])[0]
        self.assertEqual(match["flow"]["types"], "ssh")
        self.assertEqual(match["offset"], -20)

    def test_timeline_shows_how_ssh_started(self):
        items = timeline([CONNECT], [], [WINDOWS], [PROCESS])
        self.assertEqual(items[0]["event"], "process started")
        self.assertIn("powershell.exe", items[0]["detail"])

    def test_sysmon_export_imported_once(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "sysmon-x.jsonl").write_text(
                '{"event_id": 3, "record_id": 1, "computer": "c", "UtcTime": "t"}\n')
            env = {"TRAPX_DB": str(Path(folder, "t.db")), "SYSMON_DIR": folder,
                   "SURICATA_EVE": str(Path(folder, "none"))}
            seen = {}
            with mock.patch.dict(os.environ, env), mock.patch("builtins.print") as out:
                watch.import_logs(Path(folder), seen)
                watch.import_logs(Path(folder), seen)
            self.assertEqual(out.call_count, 1)


if __name__ == "__main__":
    unittest.main()
