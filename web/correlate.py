"""Match Cowrie SSH sessions to the Suricata events for the same connection."""
import json
from datetime import datetime, timezone

COWRIE_PORT = 2222
MAX_GAP_SECONDS = 30  # both clocks are on the same Kali machine
CLOCK_WARNING_SECONDS = 5


def parse_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def sysmon_row(c, began, sysmon_rows):
    """Find the Windows process that opened this connection, if Sysmon saw it."""
    for s in sysmon_rows:
        if (s["src_ip"], str(s["src_port"])) != (c.get("src_ip"), str(c.get("src_port"))):
            continue
        # Sysmon's UtcTime has no zone marker; the laptops' clocks may differ a little
        seen = parse_time(s["timestamp"]).replace(tzinfo=timezone.utc)
        if abs((seen - began).total_seconds()) <= 120:
            return s
    return None


def name_of(path):
    return (path or "?").split("\\")[-1]


def sysmon_time(row):
    return parse_time(row["timestamp"]).replace(tzinfo=timezone.utc)


def clock_offset(row, began):
    """Seconds the attack laptop's time differs from Kali's, if worth a warning."""
    if row is None:
        return None
    seconds = round((sysmon_time(row) - began).total_seconds())
    return seconds if abs(seconds) > CLOCK_WARNING_SECONDS else None


def correlate(cowrie_rows, suricata_rows, sysmon_rows=()):
    """Each row is the raw JSON text of one event. Returns newest sessions first."""
    flows = {}  # (src_ip, src_port) -> {flow_id: {"start": time, "types": set}}
    for raw in suricata_rows:
        e = json.loads(raw)
        if e.get("dest_port") != COWRIE_PORT or e.get("flow_id") is None:
            continue
        key = (e.get("src_ip"), e.get("src_port"))
        flow = flows.setdefault(key, {}).setdefault(e["flow_id"], {"start": None, "types": set()})
        flow["types"].add(e.get("event_type"))
        # the ssh line appears at once, long before the flow line is written
        if e.get("event_type") == "ssh" and flow["start"] is None and e.get("timestamp"):
            flow["start"] = parse_time(e["timestamp"])
        # "timestamp" is when Suricata wrote the line; flow.start is when it connected
        start = (e.get("flow") or {}).get("start")
        if start:
            flow["start"] = parse_time(start)

    matches = []
    for raw in cowrie_rows:
        c = json.loads(raw)
        began = parse_time(c["timestamp"])
        best = None
        for flow_id, flow in flows.get((c.get("src_ip"), c.get("src_port")), {}).items():
            if flow["start"] is None:
                continue
            gap = abs((flow["start"] - began).total_seconds())
            if gap <= MAX_GAP_SECONDS and (best is None or gap < best["gap"]):
                best = {"flow_id": flow_id, "gap": gap, "types": ", ".join(sorted(flow["types"]))}
        windows = sysmon_row(c, began, sysmon_rows)
        matches.append({"session": c.get("session"), "time": c["timestamp"][:19].replace("T", " "),
                        "ip": c.get("src_ip"), "port": c.get("src_port"), "flow": best,
                        "process": name_of(windows["image"]) if windows else None,
                        "offset": clock_offset(windows, began)})
    return sorted(matches, key=lambda m: m["time"], reverse=True)


def timeline(cowrie_rows, suricata_rows, sysmon_rows, process_rows=()):
    """One session's events from all three tools, in UTC time order."""
    items, connect = [], None
    for raw in cowrie_rows:
        c = json.loads(raw)
        name = c.get("eventid", "").replace("cowrie.", "")
        if name == "session.connect":
            connect = c
        detail = c.get("input") or (f"user={c['username']}" if c.get("username") else "")
        items.append((parse_time(c["timestamp"]), "Cowrie", name, detail))
    if connect is None:
        return []
    for raw in suricata_rows:
        e = json.loads(raw)
        # a flow line is written after the connection ends, so use its start
        when = (e.get("flow") or {}).get("start") if e.get("event_type") == "flow" else None
        items.append((parse_time(when or e["timestamp"]), "Suricata", e.get("event_type"),
                      f"{e.get('src_ip')}:{e.get('src_port')} to port {e.get('dest_port')}"))
    began = parse_time(connect["timestamp"])
    for s in sysmon_rows:
        if not sysmon_row(connect, began, [s]):
            continue
        for p in process_rows:
            if p["process_guid"] and p["process_guid"] == s["process_guid"]:
                items.append((sysmon_time(p), "Sysmon", "process started",
                              f"{p['command_line']} (started by {name_of(p['parent_image'])})"))
                break
        items.append((sysmon_time(s), "Sysmon", "network connection",
                      f"{name_of(s['image'])} on the attack laptop"))
        break
    items.sort(key=lambda i: i[0])
    return [{"time": t.astimezone(timezone.utc).strftime("%H:%M:%S.%f")[:-3],
             "source": source, "event": event, "detail": detail}
            for t, source, event, detail in items]
