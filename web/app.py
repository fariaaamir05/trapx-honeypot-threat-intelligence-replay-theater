"""Attack Replay Theater, v2.  Run from the project folder: python3 web/app.py"""
import csv
import io
import ipaddress
import json
import os
import re
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, Response, abort, g, redirect, render_template, request, url_for

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ingestion"))
from reconstruct import extract_indicators  # noqa: E402
from mitre import map_session  # noqa: E402
from ttylog import to_cast  # noqa: E402
from correlate import (clock_offset, correlate, parse_time, sysmon_row,  # noqa: E402
                       timeline)

# Attempts on password hashes, SSH keys or cron (see the rules in mitre.py).
CRITICAL = {"T1003.008", "T1098.004", "T1053.003"}
SUSPICIOUS = re.compile(r"\bwget\b|\bcurl\b|chmod \+x|\bnc\b|base64 -d|python3? -c|"
                        r"/etc/passwd|/etc/shadow|\bcrontab\b|authorized_keys")
app = Flask(__name__)
app.config["DB"] = os.environ.get("TRAPX_DB", str(ROOT / "replay.db"))


def query(sql, args=()):
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DB"])
        g.db.row_factory = sqlite3.Row
    try:
        return g.db.execute(sql, args).fetchall()
    except sqlite3.OperationalError as error:
        if "no such table" not in str(error):
            raise
        return []  # nothing ingested yet


@app.teardown_appcontext
def close_db(_error):
    if "db" in g:
        g.db.close()


app.config["TTY"] = str(ROOT / "data" / "tty")


def recording_for(events):
    """Return (path, width, height) for a session's TTY file, or None."""
    name, width, height = None, 100, 30
    for e in events:
        if e.get("eventid") == "cowrie.log.closed":
            name = str(e.get("shasum", ""))
        elif e.get("eventid") == "cowrie.client.size":
            width = e.get("width") if isinstance(e.get("width"), int) else width
            height = e.get("height") if isinstance(e.get("height"), int) else height
    # the name comes from a log file, so accept a SHA-256 and nothing else
    if not name or not re.fullmatch(r"[0-9a-f]{64}", name):
        return None
    path = Path(app.config["TTY"]) / name
    return (path, min(width, 300), min(height, 100)) if path.is_file() else None


@app.route("/session/<session_id>/cast")
def cast(session_id):
    events = [json.loads(row["raw_json"]) for row in query(
        "SELECT raw_json FROM events WHERE session_id=? ORDER BY timestamp, id", (session_id,))]
    found = recording_for(events)
    if not found:
        abort(404)
    path, width, height = found
    return Response(to_cast(path.read_bytes(), width, height), mimetype="text/plain")


def verdict_for(kind, value):
    try:
        rows = query("SELECT * FROM indicators "
                     "WHERE type=? AND indicator=?", (kind, value))
    except sqlite3.OperationalError:  # enrichment has not run yet
        rows = []
    result = dict(rows[0]) if rows else {"verdict": "not checked", "source": "-", "tags": ""}
    otx = query("SELECT pulses, checked FROM otx WHERE type=? AND indicator=?", (kind, value))
    result["otx"] = (f"{otx[0]['pulses']} pulse(s), checked {otx[0]['checked'][:10]}"
                     if otx else "not checked")
    return result


def session_rows():
    """One summary per session: counts, severity and origin."""
    sessions = query("""SELECT s.session_id, s.src_ip, s.started_at, COUNT(e.id) AS events
        FROM sessions s JOIN events e USING(session_id)
        GROUP BY s.session_id ORDER BY s.started_at DESC""")
    grouped, rows = events_by_session(), []
    for s in sessions:
        events = grouped[s["session_id"]]
        commands = [n for n, e in enumerate(events) if e["eventid"] == "cowrie.command.input"]
        critical = sorted(n for t in map_session(events) if t["id"] in CRITICAL for n in t["events"])
        suspicious = [n for n in commands if SUSPICIOUS.search(str(events[n].get("input", "")))]
        level = 2 if critical else 1 if suspicious else 0
        rows.append({**dict(s), "commands": len(commands), "level": level,
                     "severity": ("Normal", "Suspicious", "Critical")[level],
                     "first": (critical or suspicious or [0])[0],  # where Replay opens
                     "origin": origin_of(s["session_id"], s["src_ip"])})
    return rows


@app.route("/")
def index():
    return render_template("index.html", sessions=session_rows())


def session_data(session_id):
    """Everything known about one session, for the replay and report pages."""
    rows = query("SELECT raw_json FROM events WHERE session_id=? ORDER BY timestamp, id",
                 (session_id,))
    if not rows:
        abort(404)
    events, found, raw = [], {}, []
    for number, row in enumerate(rows):
        e = json.loads(row["raw_json"])
        raw.append(e)
        kind = e["eventid"].removeprefix("cowrie.")
        if kind.startswith("login"):
            detail = f"user={e.get('username')}"  # password deliberately hidden
        else:
            detail = e.get("input") or e.get("url") or ""
            if kind == "session.connect":
                detail = e.get("src_ip", "")
        flagged = kind.startswith("command") and bool(SUSPICIOUS.search(str(detail)))
        events.append({"time": e["timestamp"][11:23], "stamp": e["timestamp"], "kind": kind, "detail": detail,
                       "flagged": flagged})
        for indicator in extract_indicators([e]):
            found.setdefault(indicator, number)  # first event where it appears
    techniques = map_session(raw)
    for technique in techniques:
        if technique["id"] in CRITICAL:
            for number in technique["events"]:
                events[number]["critical"] = events[number]["flagged"] = True
    intel = [{"type": kind, "value": value, "first": first, **verdict_for(kind, value)}
             for (kind, value), first in sorted(found.items(), key=lambda item: item[1])]
    return {"session_id": session_id, "events": events, "intel": intel,
            "techniques": techniques, "recording": recording_for(raw) is not None,
            "src_ip": next((e.get("src_ip") for e in raw if e.get("src_ip")), ""),
            "started": raw[0]["timestamp"][:19], "ended": raw[-1]["timestamp"][:19]}


def network_for(session_id):
    """Suricata events for the same connection as this Cowrie session."""
    cowrie = query("""SELECT raw_json FROM events WHERE session_id=?
                      AND raw_json LIKE '%cowrie.session.connect%'""", (session_id,))
    rows = query("""SELECT raw_json, flow_id, timestamp, event_type, protocol,
                           signature, category
                    FROM suricata_events WHERE dest_port = 2222 ORDER BY timestamp""")
    matches = correlate([r["raw_json"] for r in cowrie], [r["raw_json"] for r in rows])
    if not matches or not matches[0]["flow"]:
        return []
    return [r for r in rows if r["flow_id"] == str(matches[0]["flow"]["flow_id"])]


def timeline_for(session_id):
    cowrie = query("SELECT raw_json FROM events WHERE session_id=? ORDER BY timestamp",
                   (session_id,))
    windows = query("""SELECT timestamp, image, src_ip, src_port, process_guid
                       FROM sysmon_events WHERE event_id = 3 AND dest_port = '2222'""")
    processes = query("""SELECT timestamp, process_guid, command_line, parent_image
                         FROM sysmon_events WHERE event_id = 1""")
    return timeline([r["raw_json"] for r in cowrie],
                    [r["raw_json"] for r in network_for(session_id)], windows, processes)


def offset_for(session_id):
    rows = query("""SELECT raw_json FROM events WHERE session_id=?
                    AND raw_json LIKE '%cowrie.session.connect%'""", (session_id,))
    if not rows:
        return None
    c = json.loads(rows[0]["raw_json"])
    began = parse_time(c["timestamp"])
    windows = query("""SELECT timestamp, src_ip, src_port FROM sysmon_events
                       WHERE event_id = 3 AND dest_port = '2222'""")
    return clock_offset(sysmon_row(c, began, windows), began)


def summarize(data):
    """A few plain lines about one session, built only from what was recorded."""
    events = data["events"]
    logins = [e["detail"] for e in events if e["kind"] == "login.success"]
    failed = sum(e["kind"] == "login.failed" for e in events)
    commands = [e["detail"] for e in events if e["kind"] == "command.input"]
    risky = [e["detail"] for e in events if e["kind"] == "command.input" and e["flagged"]]
    lines = [f"Connection from {data['src_ip']}.",
             (f"Login succeeded ({logins[0]}) after {failed} failed attempt(s)." if logins
              else f"No successful login; {failed} failed attempt(s)."),
             (f"{len(commands)} command(s): {', '.join(commands[:8])}"
              + (" ..." if len(commands) > 8 else "") if commands else "No commands were run.")]
    if commands:
        lines.append(f"Flagged by rules: {', '.join(risky[:8])}" if risky
                     else "No command matched a risk rule.")
    return lines


def session_choices():
    return query("SELECT session_id, started_at FROM sessions ORDER BY started_at DESC")


@app.route("/replay")
def theater():
    """Open the theater directly: newest real session, else newest sample."""
    ids = [row["session_id"] for row in session_choices()]
    if not ids:
        return redirect(url_for("index"))
    latest = next((i for i in ids if not i.startswith("SAMPLE-")), ids[0])
    return redirect(url_for("replay", session_id=latest))


@app.route("/session/<session_id>")
def replay(session_id):
    data = session_data(session_id)
    return render_template("replay.html", choices=session_choices(), summary=summarize(data),
                           offset=offset_for(session_id), network=network_for(session_id),
                           timeline=timeline_for(session_id), **data)


@app.route("/session/<session_id>/report")
def report(session_id):
    data = session_data(session_id)
    kinds = [e["kind"] for e in data["events"]]
    counts = {"Events": len(kinds), "Failed logins": kinds.count("login.failed"),
              "Successful logins": kinds.count("login.success"),
              "Commands": kinds.count("command.input"),
              "File downloads": kinds.count("session.file_download")}
    return render_template("report.html", counts=counts, summary=summarize(data),
                           timeline=timeline_for(session_id), offset=offset_for(session_id),
                           origin=origin_of(session_id, data["src_ip"]),
                           generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), **data)


def origin_of(session_id, src_ip):
    """Where a session came from, so test data is never mistaken for real attacks."""
    if session_id.startswith("SAMPLE-"):
        return "synthetic sample"
    try:
        return "live capture" if ipaddress.ip_address(src_ip).is_global else "controlled test"
    except ValueError:
        return "unknown"


app.add_template_global(origin_of)


def sessions_with(kind, value):
    rows = query("""SELECT s.session_id, s.src_ip, s.started_at FROM session_indicators i
        JOIN sessions s ON s.session_id=i.session_id
        WHERE i.type=? AND i.indicator=? ORDER BY s.started_at DESC""", (kind, value))
    return [{**dict(row), "origin": origin_of(row["session_id"], row["src_ip"])} for row in rows]


def load_iocs():
    """Indicators seen in sessions, with their enrichment verdicts."""
    try:
        rows = query("""SELECT s.indicator, s.type, COUNT(DISTINCT s.session_id) AS sessions,
              COALESCE(i.verdict, 'not checked') AS verdict, i.source, i.score, i.tags,
              i.last_seen AS checked,
              (SELECT MIN(x.started_at) FROM sessions x JOIN session_indicators y USING(session_id)
                WHERE y.indicator=s.indicator AND y.type=s.type) AS first_seen
            FROM session_indicators s
            LEFT JOIN indicators i ON i.indicator=s.indicator AND i.type=s.type
            GROUP BY s.indicator, s.type""")
    except sqlite3.OperationalError:  # reconstruction or enrichment has not run
        return []
    return [{**dict(row), "origins": sorted({s["origin"] for s in
             sessions_with(row["type"], row["indicator"])})} for row in rows]


def investigate(value, sessions):
    """Commands and other indicators from the sessions where this one appeared."""
    grouped = events_by_session()
    commands, related, direct = [], {}, set()
    for s in sessions:
        events = grouped.get(s["session_id"], [])
        for n, e in enumerate(events):
            found = extract_indicators([e])
            if any(v == value for _, v in found):  # e.g. a download naming both URL and hash
                direct.update(pair for pair in found if pair[1] != value)
            if e["eventid"] == "cowrie.command.input":
                text = str(e.get("input", ""))
                commands.append({"session": s["session_id"], "number": n, "stamp": e["timestamp"],
                                 "command": text[:160], "mentions": value in text})
        for kind, other in extract_indicators(events):
            if other != value:
                related.setdefault((kind, other), set()).add(s["session_id"])
    commands.sort(key=lambda c: c["stamp"])
    ranked = sorted(related.items(), key=lambda item: (item[0] not in direct, -len(item[1]), item[0]))
    return commands, [{"type": kind, "value": other, "shared": len(ids), "direct": (kind, other) in direct,
                       "verdict": verdict_for(kind, other)["verdict"]}
                      for (kind, other), ids in ranked]


@app.route("/indicator")
def indicator():
    kind, value = request.args.get("type", ""), request.args.get("value", "")
    sessions = sessions_with(kind, value)
    if not sessions:
        abort(404)
    commands, related = investigate(value, sessions)
    seen = sorted(s["started_at"] for s in sessions if s["started_at"])
    return render_template("indicator.html", kind=kind, value=value, sessions=sessions,
                           commands=commands[-30:], total_commands=len(commands), related=related,
                           first=seen[0] if seen else "", last=seen[-1] if seen else "",
                           intel=verdict_for(kind, value))


@app.route("/iocs")
def iocs():
    verdict = request.args.get("verdict", "")
    sort = request.args.get("sort", "verdict")
    if sort not in ("indicator", "type", "verdict", "sessions"):
        sort = "verdict"
    search, kind, origin = (request.args.get(k, "") for k in ("q", "type", "origin"))
    every = load_iocs()
    matching = [r for r in every
                if search.lower() in r["indicator"].lower()
                and (not kind or r["type"] == kind)
                and (not origin or origin in r["origins"])]
    counts = {}
    for r in matching:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    rows = [r for r in matching if not verdict or r["verdict"] == verdict]
    rows.sort(key=lambda r: r[sort], reverse=sort == "sessions")
    pages = max(1, (len(rows) + 24) // 25)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    return render_template("iocs.html", rows=rows[(page - 1) * 25:page * 25],
                           verdict=verdict, sort=sort, page=page, pages=pages,
                           counts=counts, matching=len(matching), q=search, kind=kind, origin=origin,
                           kinds=sorted({r["type"] for r in every}),
                           origins=sorted({o for r in every for o in r["origins"]}),
                           total=len(every),
                           malicious=sum(r["verdict"] == "malicious" for r in every),
                           real=sum(r["verdict"] == "malicious" and r["source"] != "sample data" for r in every),
                           clean=sum(r["verdict"] == "clean" for r in every))


@app.route("/blocklist.csv")
def blocklist():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["indicator", "type", "verdict", "source", "score", "checked"])
    for r in load_iocs():
        if r["verdict"] == "malicious" and r["source"] != "sample data":
            value = r["indicator"]
            if value.startswith(("=", "+", "-", "@")):  # stop spreadsheet formulas
                value = "'" + value
            writer.writerow([value, r["type"], r["verdict"], r["source"], r["score"], r["checked"]])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=blocklist.csv"})


def event_stats():
    """Counts for the dashboard charts: logins, top usernames, top event types."""
    users, types = Counter(), Counter()
    for row in query("SELECT raw_json FROM events"):
        e = json.loads(row["raw_json"])
        kind = str(e.get("eventid", "")).removeprefix("cowrie.")
        types[kind] += 1
        if kind.startswith("login."):
            users[str(e.get("username", ""))[:40]] += 1
    logins = [("Failed", types["login.failed"]), ("Successful", types["login.success"])]
    return [{"id": "logins", "title": "Failed and successful logins", "data": logins},
            {"id": "users", "title": "Top usernames tried", "data": users.most_common(5)},
            {"id": "types", "title": "Top event types", "data": types.most_common(8)}]


@app.route("/dashboard")
def dashboard():
    sessions = query("SELECT src_ip, started_at FROM sessions")
    iocs = load_iocs()
    countries = {r["indicator"]: r["tags"].split(";")[0].removeprefix("country=")
                 for r in iocs
                 if r["type"] == "ip" and (r["tags"] or "").startswith("country=")}
    hours, top = {}, {}
    for s in sessions:
        if s["started_at"]:
            hour = s["started_at"][:13].replace("T", " ") + ":00"
            hours[hour] = hours.get(hour, 0) + 1
        if s["src_ip"]:
            country = countries.get(s["src_ip"], "private or unknown")
            top[country] = top.get(country, 0) + 1
    try:
        places = [dict(row) for row in query(
            "SELECT g.indicator AS ip, g.country, g.lat, g.lon, "
            "MAX(s.session_id LIKE 'SAMPLE-%') AS sample "
            "FROM geo g JOIN sessions s ON s.src_ip=g.indicator GROUP BY g.indicator")]
    except sqlite3.OperationalError:  # no locations yet
        places = []
    samples = len(query("SELECT 1 FROM sessions WHERE session_id LIKE 'SAMPLE-%'"))
    totals = {"Sessions": len(sessions),
              "Unique IPs": len({s["src_ip"] for s in sessions if s["src_ip"]}),
              "Malicious indicators": sum(r["verdict"] == "malicious" for r in iocs)}
    seen, commands = {}, []
    for session_id, events in events_by_session().items():
        mapped = map_session(events)
        critical = {n for t in mapped if t["id"] in CRITICAL for n in t["events"]}
        for n, e in enumerate(events):
            text = str(e.get("input", ""))
            if e["eventid"].startswith("cowrie.command") and (n in critical or SUSPICIOUS.search(text)):
                commands.append({"session": session_id, "number": n, "stamp": e["timestamp"],
                                 "command": text[:120], "critical": n in critical})
        for t in mapped:
            entry = seen.setdefault(t["id"], {"id": t["id"], "name": t["name"], "matches": 0, "last": ""})
            entry["matches"] += len(t["events"])
            entry["last"] = max([entry["last"], *(events[n]["timestamp"] for n in t["events"])])
    totals["Critical commands"] = sum(c["critical"] for c in commands)
    recent = sorted(commands, key=lambda c: c["stamp"], reverse=True)[:6]
    techniques = sorted(seen.values(), key=lambda t: t["last"], reverse=True)[:5]
    activity = sorted(hours.items())
    ranking = sorted(top.items(), key=lambda item: -item[1])[:5]
    return render_template("dashboard.html", totals=totals,
                           activity=activity, countries=ranking,
                           places=places, samples=samples, techniques=techniques, recent=recent,
                           charts=event_stats())


app.config["LOG"] = str(ROOT / "data" / "log" / "cowrie.json")


def events_by_session():
    grouped = {}
    for row in query("SELECT session_id, raw_json FROM events ORDER BY timestamp, id"):
        grouped.setdefault(row["session_id"], []).append(json.loads(row["raw_json"]))
    return grouped


app.config["HEARTBEAT"] = str(ROOT / "data" / "watcher.heartbeat")


def collector_running():
    beat = Path(app.config["HEARTBEAT"])
    return beat.is_file() and datetime.now().timestamp() - beat.stat().st_mtime < 30


def open_sessions():
    """Connections that have not closed and were active in the last 10 minutes."""
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S")
    found = []
    for session_id, events in events_by_session().items():
        if (session_id.startswith("SAMPLE-") or events[-1]["timestamp"] < cutoff
                or any(e["eventid"] == "cowrie.session.closed" for e in events)):
            continue
        ip = next((e.get("src_ip") for e in events if e.get("src_ip")), "")
        commands = [str(e.get("input", "")) for e in events if e["eventid"] == "cowrie.command.input"]
        found.append({"sid": session_id, "ip": ip, "started": events[0]["timestamp"][11:19],
                      "user": next((e.get("username") for e in events
                                    if e["eventid"] == "cowrie.login.success"), None),
                      "commands": len(commands), "last": commands[-1][:80] if commands else ""})
    return found


@app.route("/network")
def network_monitor():
    events = query("""
        SELECT id, timestamp, event_type, src_ip, src_port,
               dest_ip, dest_port, protocol, signature,
               severity, category, flow_id, community_id
        FROM suricata_events
        ORDER BY timestamp DESC, id DESC
        LIMIT 200
    """)

    totals = {
        "Total events": len(query("SELECT id FROM suricata_events")),
        "Alerts": len(query("SELECT id FROM suricata_events WHERE event_type='alert'")),
        "Flows": len(query("SELECT id FROM suricata_events WHERE event_type='flow'")),
        "DNS events": len(query("SELECT id FROM suricata_events WHERE event_type='dns'")),
        "High priority": len(query(
            "SELECT id FROM suricata_events WHERE event_type='alert' AND severity=1"
        )),
    }

    event_types = query("""
        SELECT event_type, COUNT(*) AS count
        FROM suricata_events
        GROUP BY event_type
        ORDER BY count DESC
    """)

    return render_template(
        "network.html",
        events=events,
        totals=totals,
        event_types=event_types
    )


@app.route("/sysmon")
def sysmon_monitor():
    term = request.args.get("q", "").strip()
    like = f"%{term}%"
    events = query("""
        SELECT * FROM sysmon_events
        WHERE ? = '' OR image LIKE ? OR command_line LIKE ?
              OR username LIKE ? OR dest_ip LIKE ? OR dest_port LIKE ?
        ORDER BY timestamp DESC, id DESC
        LIMIT 200
    """, (term, like, like, like, like, like))
    counts = {r["event_id"]: r["n"] for r in query(
        "SELECT event_id, COUNT(*) AS n FROM sysmon_events GROUP BY event_id")}
    totals = {"Total events": sum(counts.values()),
              "Processes": counts.get(1, 0), "Network connections": counts.get(3, 0)}
    return render_template("sysmon.html", events=events, totals=totals, term=term)


@app.route("/correlation")
def correlation():
    cowrie = query("""SELECT raw_json FROM events
                      WHERE raw_json LIKE '%cowrie.session.connect%'
                      AND session_id NOT LIKE 'SAMPLE-%'""")
    network = query("SELECT raw_json FROM suricata_events WHERE dest_port = 2222")
    windows = query("""SELECT timestamp, image, src_ip, src_port FROM sysmon_events
                       WHERE event_id = 3 AND dest_port = '2222'""")
    matches = correlate([r["raw_json"] for r in cowrie], [r["raw_json"] for r in network],
                        windows)
    return render_template("correlation.html", matches=matches)


@app.route("/live")
def live():
    rows = []
    for row in query("""SELECT id, session_id, raw_json FROM events WHERE session_id NOT LIKE 'SAMPLE-%'
                        ORDER BY timestamp DESC, id DESC LIMIT 30"""):
        e = json.loads(row["raw_json"])
        kind = e["eventid"].removeprefix("cowrie.")
        detail = (f"user={e.get('username')}" if kind.startswith("login")  # no passwords
                  else e.get("input") or e.get("url") or "")
        level = 0
        if kind == "command.input":
            if any(t["id"] in CRITICAL for t in map_session([e])):
                level = 2
            elif SUSPICIOUS.search(str(detail)):
                level = 1
        rows.append({"id": row["id"], "time": e["timestamp"][:19].replace("T", " "), "sid": row["session_id"],
                     "kind": kind, "detail": detail, "level": level})
    return render_template("live.html", rows=rows, active=open_sessions(),
                           collecting=collector_running())


@app.route("/mitre")
def mitre_overview():
    found = {}
    for session_id, events in events_by_session().items():
        for t in map_session(events):
            entry = found.setdefault(t["id"], {"id": t["id"], "name": t["name"], "events": 0,
                                               "critical": t["id"] in CRITICAL,
                                               "captured": [], "samples": []})
            entry["events"] += len(t["events"])
            entry["samples" if session_id.startswith("SAMPLE-") else "captured"].append(session_id)
    techniques = sorted(found.values(), key=lambda t: (not t["critical"], -t["events"], t["id"]))
    return render_template("mitre.html", techniques=techniques)


@app.route("/reports")
def reports():
    return render_template("reports.html", sessions=session_rows())


@app.route("/health")
def health():
    def stamp(seconds):
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    log = Path(app.config["LOG"])
    newest = query("SELECT MAX(timestamp) AS t FROM events WHERE session_id NOT LIKE 'SAMPLE-%'")
    unchecked = sum(r["verdict"] == "not checked" for r in load_iocs())
    checks = [
        ("Cowrie log file", f"{log.stat().st_size} bytes" if log.is_file() else "not found"),
        ("Log last written", stamp(log.stat().st_mtime) if log.is_file() else "-"),
        ("Newest ingested event", (newest[0]["t"] or "none")[:19] if newest else "none"),
        ("Events stored", len(query("SELECT 1 FROM events"))),
        ("Indicators waiting for a verdict", unchecked),
    ]
    return render_template("health.html", checks=checks)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)  # local only, debug off
