"""Attack Replay Theater, v1.  Run from the project folder: python3 web/app.py"""
import json
import os
import sqlite3
from pathlib import Path

from flask import Flask, abort, g, render_template

ROOT = Path(__file__).resolve().parents[1]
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
    events = []
    for row in rows:
        e = json.loads(row["raw_json"])
        kind = e["eventid"].removeprefix("cowrie.")
        if kind.startswith("login"):
            detail = f"user={e.get('username')}"  # password deliberately hidden
        else:
            detail = e.get("input") or e.get("url") or e.get("src_ip") or ""
        events.append({"time": e["timestamp"][11:23], "kind": kind, "detail": detail})
    return render_template("replay.html", session_id=session_id, events=events)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)  # local only, debug off
