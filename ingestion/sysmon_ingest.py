"""Ingest exported Sysmon events (JSON lines) into a separate NexTrace table.

Usage:
    python3 ingestion/sysmon_ingest.py path/to/sysmon-export.jsonl

Only process creation (1) and network connection (3) events are stored.
Running it again skips events that were already imported.
"""
import json
import os
import sqlite3
import sys

DB = os.environ.get("TRAPX_DB", "replay.db")

# database column -> exported field
FIELDS = {
    "event_id": "event_id", "record_id": "record_id", "computer": "computer",
    "timestamp": "UtcTime", "process_guid": "ProcessGuid", "process_id": "ProcessId",
    "image": "Image", "command_line": "CommandLine", "parent_image": "ParentImage",
    "username": "User", "protocol": "Protocol", "src_ip": "SourceIp",
    "src_port": "SourcePort", "dest_ip": "DestinationIp",
    "dest_port": "DestinationPort",
}


def ingest(path, db_path=DB):
    db = sqlite3.connect(db_path)
    added = skipped = 0
    with db:
        db.execute(f"""CREATE TABLE IF NOT EXISTS sysmon_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, {', '.join(FIELDS)}, raw_json TEXT,
            UNIQUE (computer, record_id, timestamp))""")
        sql = (f"INSERT OR IGNORE INTO sysmon_events ({', '.join(FIELDS)}, raw_json) "
               f"VALUES ({', '.join('?' * (len(FIELDS) + 1))})")
        # utf-8-sig removes the marker Windows PowerShell puts at the start
        with open(path, encoding="utf-8-sig", errors="replace") as log:
            for line in log:
                try:
                    event = json.loads(line)
                    if event["event_id"] not in (1, 3):
                        continue
                except (json.JSONDecodeError, KeyError, TypeError):
                    skipped += 1
                    continue
                values = [event.get(key) for key in FIELDS.values()]
                added += db.execute(sql, values + [line.strip()]).rowcount
    db.close()
    return added, skipped


if __name__ == "__main__":
    if len(sys.argv) != 2 or not os.path.isfile(sys.argv[1]):
        sys.exit("Usage: python3 ingestion/sysmon_ingest.py path/to/sysmon-export.jsonl")
    added, skipped = ingest(sys.argv[1])
    print(f"Imported {added} new Sysmon events. Skipped {skipped} unreadable lines.")
