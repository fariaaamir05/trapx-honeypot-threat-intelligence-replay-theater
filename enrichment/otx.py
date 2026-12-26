"""AlienVault OTX second opinion: how many community "pulses" mention an indicator.

Shown beside the other results; it does not change their verdicts.
Run from the project folder: python3 enrichment/otx.py
"""
import ipaddress
import json
import os
import sqlite3
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from worker import load_env

SECTIONS = {"ip": "IPv4", "hash": "file", "url": "url"}


def lookup(kind, value, key):
    section = SECTIONS[kind]
    if kind == "ip" and ":" in value:
        section = "IPv6"
    url = (f"https://otx.alienvault.com/api/v1/indicators/{section}/"
           f"{urllib.parse.quote(value, safe='')}/general")
    req = urllib.request.Request(url, headers={"X-OTX-API-KEY": key})
    with urllib.request.urlopen(req, timeout=30) as response:
        return int(json.load(response)["pulse_info"]["count"])


def enrich(db, key, fetch=lookup):
    """Check indicators not yet cached. Failures are not cached, so they are retried."""
    db.execute("""CREATE TABLE IF NOT EXISTS otx(indicator TEXT, type TEXT, pulses INTEGER,
        checked TEXT, PRIMARY KEY(indicator, type))""")
    todo = db.execute("""SELECT DISTINCT s.type, s.indicator FROM session_indicators s
        LEFT JOIN otx o ON o.indicator=s.indicator AND o.type=s.type
        LEFT JOIN indicators i ON i.indicator=s.indicator AND i.type=s.type
        WHERE o.indicator IS NULL AND COALESCE(i.source, '') != 'sample data'""").fetchall()
    for kind, value in todo:
        try:
            if kind == "ip" and not ipaddress.ip_address(value).is_global:
                continue  # never send private addresses
            pulses = fetch(kind, value, key)
        except (OSError, ValueError, KeyError) as error:
            print(f"OTX error for {kind} {value!r}: {error}")
            continue
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with db:
            db.execute("INSERT INTO otx VALUES(?,?,?,?)", (value, kind, pulses, now))
        print(f"{kind:4} {value!r}: {pulses} pulse(s)")


def main():
    load_env()
    key = os.environ.get("OTX_API_KEY")
    if not key:
        print("OTX skipped: no OTX_API_KEY in .env")
        return
    db = sqlite3.connect(os.environ.get("TRAPX_DB", "replay.db"))
    ready = db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name IN "
                       "('session_indicators', 'indicators')").fetchone()[0]
    if ready != 2:
        sys.exit("run ingestion, reconstruct.py and worker.py first")
    enrich(db, key)


if __name__ == "__main__":
    main()
