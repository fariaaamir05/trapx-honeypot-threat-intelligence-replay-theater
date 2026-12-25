"""List sessions, or print one in order:  show_session.py [session_id]"""
import json, sqlite3, sys

db = sqlite3.connect("replay.db")
if len(sys.argv) < 2:
    for row in db.execute("""SELECT s.session_id, s.src_ip, s.started_at, COUNT(e.id)
            FROM sessions s JOIN events e USING(session_id)
            GROUP BY s.session_id ORDER BY MIN(e.timestamp)"""):
        print(*row, sep="  ")
else:
    for ts, kind, raw in db.execute(
            "SELECT timestamp,event_type,raw_json FROM events WHERE session_id=? ORDER BY timestamp,id",
            (sys.argv[1],)):
        e = json.loads(raw)
        if kind == "cowrie.login.failed":
            detail = f"Failed login: {e.get('username', 'unknown')}"
        elif kind == "cowrie.login.success":
            detail = f"Successful login: {e.get('username', 'unknown')}"
        else:
            detail = e.get("input") or e.get("url") or e.get("src_ip") or ""
        print(ts[11:23], f"{kind.removeprefix('cowrie.'):24}", repr(detail)[1:-1])
