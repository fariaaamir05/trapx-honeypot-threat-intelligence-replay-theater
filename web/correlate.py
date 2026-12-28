"""Match Cowrie SSH sessions to the Suricata events for the same connection."""
import json
from datetime import datetime, timezone

COWRIE_PORT = 2222
MAX_GAP_SECONDS = 30  # both clocks are on the same Kali machine


def parse_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def sysmon_match(c, began, sysmon_rows):
    """Find the Windows process that opened this connection, if Sysmon saw it."""
    for s in sysmon_rows:
        if (s["src_ip"], str(s["src_port"])) != (c.get("src_ip"), str(c.get("src_port"))):
            continue
        # Sysmon's UtcTime has no zone marker; the laptops' clocks may differ a little
        seen = parse_time(s["timestamp"]).replace(tzinfo=timezone.utc)
        if abs((seen - began).total_seconds()) <= 120:
            return s["image"].split("\\")[-1]
    return None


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
        matches.append({"session": c.get("session"), "time": c["timestamp"][:19].replace("T", " "),
                        "ip": c.get("src_ip"), "port": c.get("src_port"), "flow": best,
                        "process": sysmon_match(c, began, sysmon_rows)})
    return sorted(matches, key=lambda m: m["time"], reverse=True)
