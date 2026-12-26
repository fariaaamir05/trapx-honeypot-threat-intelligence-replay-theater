"""Rebuild a session and extract its indicators.

Usage:  python3 ingestion/reconstruct.py [session_id]
"""
import json
import os
import re
import sqlite3
import sys

URL_RE = re.compile(r"""(?:https?|ftp|tftp)://[^\s'";|&<>]+""")


FILE_EVENTS = {"cowrie.session.file_download", "cowrie.session.file_upload"}


def load_events(db, session_id):
    rows = db.execute(
        "SELECT raw_json FROM events WHERE session_id=? ORDER BY timestamp, id",
        (session_id,))
    return [json.loads(raw) for (raw,) in rows]


def extract_indicators(events):
    """Return a sorted list of unique (type, value) pairs."""
    found = set()
    for e in events:
        if e.get("src_ip"):
            found.add(("ip", e["src_ip"]))
        # only attacker files: log.closed also has a shasum (the TTY recording)
        if e.get("shasum") and e.get("eventid") in FILE_EVENTS:
            found.add(("hash", e["shasum"]))
        for field in ("url", "input"):
            for url in URL_RE.findall(str(e.get(field) or "")):
                found.add(("url", url))
    return sorted(found)


def save(db, session_id, events, indicators):
    columns = [row[1] for row in db.execute("PRAGMA table_info(sessions)")]
    with db:
        if "event_count" not in columns:
            db.execute("ALTER TABLE sessions ADD COLUMN event_count INTEGER")
        db.execute("""CREATE TABLE IF NOT EXISTS session_indicators(
            session_id TEXT, type TEXT, indicator TEXT,
            PRIMARY KEY(session_id, type, indicator))""")
        db.execute("UPDATE sessions SET event_count=? WHERE session_id=?",
                   (len(events), session_id))
        # replace old results, so a corrected rule also removes wrong rows
        db.execute("DELETE FROM session_indicators WHERE session_id=?", (session_id,))
        db.executemany("INSERT OR IGNORE INTO session_indicators VALUES(?,?,?)",
                       [(session_id, kind, value) for kind, value in indicators])


def describe(e):
    kind = e["eventid"]
    if kind.startswith("cowrie.login"):
        return f"user={e.get('username')}"  # password deliberately hidden
    return str(e.get("input") or e.get("url") or e.get("src_ip") or "")


def safe(text):
    """Escape control characters so attacker input cannot control the terminal."""
    return repr(text)[1:-1]


def main():
    db = sqlite3.connect(os.environ.get("TRAPX_DB", "replay.db"))
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='events'").fetchone():
        sys.exit("no data yet: run ingestion first")
    ids = sys.argv[1:] or [row[0] for row in db.execute(
        "SELECT session_id FROM sessions ORDER BY started_at")]
    for session_id in ids:
        events = load_events(db, session_id)
        if not events:
            print(f"no events for session {safe(session_id)}")
            continue
        indicators = extract_indicators(events)
        save(db, session_id, events, indicators)
        print(f"\nSession {safe(session_id)} ({len(events)} events)")
        for e in events:
            name = e["eventid"].removeprefix("cowrie.")
            print(f"  {e['timestamp'][11:23]}  {name:24}{safe(describe(e))}")
        print("Indicators:")
        for kind, value in indicators:
            print(f"  {kind:5}{safe(value)}")


if __name__ == "__main__":
    main()
