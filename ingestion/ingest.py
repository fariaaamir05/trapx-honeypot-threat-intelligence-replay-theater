"""Load new cowrie.json lines into SQLite. Safe to run again and again."""
import json, os, sqlite3, sys

LOG = sys.argv[1] if len(sys.argv) > 1 else "data/log/cowrie.json"
DB = os.environ.get("TRAPX_DB", "replay.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(session_id TEXT PRIMARY KEY, src_ip TEXT,
  started_at TEXT, ended_at TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, session_id TEXT,
  timestamp TEXT, event_type TEXT, raw_json TEXT);
CREATE TABLE IF NOT EXISTS offsets(path TEXT PRIMARY KEY, inode INTEGER, pos INTEGER);
"""

def main():
    if not os.path.isfile(LOG):
        sys.exit(f"log not found: {LOG} (is Cowrie running, and are you in the project folder?)")
    db = sqlite3.connect(DB)
    db.executescript(SCHEMA)
    st = os.stat(LOG)
    row = db.execute("SELECT inode, pos FROM offsets WHERE path=?", (LOG,)).fetchone()
    # start over if the log was rotated or truncated
    pos = row[1] if row and row[0] == st.st_ino and row[1] <= st.st_size else 0
    count = 0
    with open(LOG, "rb") as f, db:  # one transaction: events + offset together
        f.seek(pos)
        for line in f:
            if not line.endswith(b"\n"):
                break  # half-written line, read it next time
            pos += len(line)
            try:
                e = json.loads(line)
                sid, ts, kind = e["session"], e["timestamp"], e["eventid"]
            except (ValueError, KeyError, TypeError):
                continue
            db.execute("INSERT INTO events(session_id,timestamp,event_type,raw_json) VALUES(?,?,?,?)",
                       (sid, ts, kind, line.decode("utf-8", "replace")))
            db.execute("INSERT OR IGNORE INTO sessions(session_id) VALUES(?)", (sid,))
            if kind == "cowrie.session.connect":
                db.execute("UPDATE sessions SET src_ip=?, started_at=? WHERE session_id=?",
                           (e.get("src_ip"), ts, sid))
            elif kind == "cowrie.session.closed":
                db.execute("UPDATE sessions SET ended_at=? WHERE session_id=?", (ts, sid))
            count += 1
        db.execute("INSERT OR REPLACE INTO offsets VALUES(?,?,?)", (LOG, st.st_ino, pos))
    print(f"ingested {count} new events")

if __name__ == "__main__":
    main()
