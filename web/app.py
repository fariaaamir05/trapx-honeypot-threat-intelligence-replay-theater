"""Attack Replay Theater, v2.  Run from the project folder: python3 web/app.py"""
import json
import os
import re
import sqlite3
import sys
from pathlib import Path

from flask import Flask, abort, g, render_template

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ingestion"))
from reconstruct import extract_indicators  # noqa: E402

SUSPICIOUS = re.compile(r"\bwget\b|\bcurl\b|chmod \+x|\bnc\b|base64 -d|python3? -c|"
                        r"/etc/passwd|/etc/shadow|\bcrontab\b|authorized_keys")
app = Flask(__name__)
app.config["DB"] = os.environ.get("TRAPX_DB", str(ROOT / "replay.db"))


def query(sql, args=()):
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DB"])
        g.db.row_factory = sqlite3.Row
    return g.db.execute(sql, args).fetchall()


@app.teardown_appcontext
def close_db(_error):
    if "db" in g:
        g.db.close()


def verdict_for(kind, value):
    try:
        rows = query("SELECT verdict, source, tags FROM indicators "
                     "WHERE type=? AND indicator=?", (kind, value))
    except sqlite3.OperationalError:  # enrichment has not run yet
        rows = []
    return dict(rows[0]) if rows else {"verdict": "not checked", "source": "-", "tags": ""}


@app.route("/")
def index():
    sessions = query("""SELECT s.session_id, s.src_ip, s.started_at, COUNT(e.id) AS events
        FROM sessions s JOIN events e USING(session_id)
        GROUP BY s.session_id ORDER BY s.started_at DESC""")
    return render_template("index.html", sessions=sessions)


@app.route("/session/<session_id>")
def replay(session_id):
    rows = query("SELECT raw_json FROM events WHERE session_id=? ORDER BY timestamp, id",
                 (session_id,))
    if not rows:
        abort(404)
    events, found = [], {}
    for number, row in enumerate(rows):
        e = json.loads(row["raw_json"])
        kind = e["eventid"].removeprefix("cowrie.")
        if kind.startswith("login"):
            detail = f"user={e.get('username')}"  # password deliberately hidden
        else:
            detail = e.get("input") or e.get("url") or ""
            if kind == "session.connect":
                detail = e.get("src_ip", "")
        flagged = kind.startswith("command") and bool(SUSPICIOUS.search(str(detail)))
        events.append({"time": e["timestamp"][11:23], "kind": kind, "detail": detail,
                       "flagged": flagged})
        for indicator in extract_indicators([e]):
            found.setdefault(indicator, number)  # first event where it appears
    intel = [{"type": kind, "value": value, "first": first, **verdict_for(kind, value)}
             for (kind, value), first in sorted(found.items(), key=lambda item: item[1])]
    return render_template("replay.html", session_id=session_id, events=events, intel=intel)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)  # local only, debug off
