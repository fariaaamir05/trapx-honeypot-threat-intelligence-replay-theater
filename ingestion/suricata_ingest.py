
"""Ingest Suricata EVE JSON events into the separate NexTrace table.

Usage:
    python ingestion/suricata_ingest.py path/to/eve.json

The Suricata log path is supplied at runtime because it is local
to the machine running Suricata.
"""
import json
import os
import sqlite3
import sys
from pathlib import Path

DB = os.environ.get("TRAPX_DB", "replay.db")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python ingestion/suricata_ingest.py path/to/eve.json")

    log_path = Path(sys.argv[1]).expanduser()

    if not log_path.is_file():
        sys.exit(f"Suricata EVE log not found: {log_path}")

    db = sqlite3.connect(DB)

    db.executescript("""
        CREATE TABLE IF NOT EXISTS suricata_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            src_ip TEXT,
            src_port INTEGER,
            dest_ip TEXT,
            dest_port INTEGER,
            protocol TEXT,
            signature TEXT,
            severity INTEGER,
            category TEXT,
            flow_id TEXT,
            community_id TEXT,
            raw_json TEXT
        );

        CREATE TABLE IF NOT EXISTS suricata_offsets (
            path TEXT PRIMARY KEY,
            inode INTEGER,
            pos INTEGER
        );
    """)

    stat = log_path.stat()
    path_key = str(log_path.resolve())

    row = db.execute(
        "SELECT inode, pos FROM suricata_offsets WHERE path=?",
        (path_key,)
    ).fetchone()

    # Start from the saved position, or restart if the log was replaced
    # or truncated.
    pos = row[1] if row and row[0] == stat.st_ino and row[1] <= stat.st_size else 0

    added = 0

    with db:
        with log_path.open("rb") as log:
            log.seek(pos)

            while True:
                line = log.readline()

                # Leave incomplete final lines for the next run.
                if not line or not line.endswith(b"\n"):
                    break

                pos += len(line)

                try:
                    event = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue

                # Store only network/security event types.
                event_type = event.get("event_type")
                if event_type not in {
                    "alert", "flow", "dns", "http", "tls",
                    "ssh", "anomaly"
                }:
                    continue

                alert = event.get("alert") or {}

                db.execute("""
                    INSERT INTO suricata_events (
                        timestamp, event_type, src_ip, src_port,
                        dest_ip, dest_port, protocol, signature,
                        severity, category, flow_id, community_id,
                        raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event.get("timestamp"),
                    event_type,
                    event.get("src_ip"),
                    event.get("src_port"),
                    event.get("dest_ip"),
                    event.get("dest_port"),
                    event.get("proto"),
                    alert.get("signature"),
                    alert.get("severity"),
                    alert.get("category"),
                    str(event.get("flow_id")) if event.get("flow_id") is not None else None,
                    event.get("community_id"),
                    line.decode("utf-8", "replace")
                ))

                added += 1

        db.execute("""
            INSERT OR REPLACE INTO suricata_offsets(path, inode, pos)
            VALUES (?, ?, ?)
        """, (path_key, stat.st_ino, pos))

    print(f"Imported {added} new Suricata events.")


if __name__ == "__main__":
    main()
