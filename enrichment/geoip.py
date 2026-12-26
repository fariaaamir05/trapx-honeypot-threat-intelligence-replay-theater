"""Store country, ASN and coordinates for public source IPs (ip-api.com).

Run from the project folder: python3 enrichment/geoip.py
"""
import ipaddress
import json
import os
import sqlite3
import sys
import time
import urllib.request


def lookup(ip):
    url = f"http://ip-api.com/json/{ip}?fields=status,countryCode,lat,lon,as"
    with urllib.request.urlopen(url, timeout=20) as response:
        return json.load(response)


def main():
    db = sqlite3.connect(os.environ.get("TRAPX_DB", "replay.db"))
    db.execute("""CREATE TABLE IF NOT EXISTS geo(indicator TEXT PRIMARY KEY, country TEXT,
        lat REAL, lon REAL, asn TEXT)""")
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='sessions'").fetchone():
        sys.exit("no sessions yet: run ingestion first")
    ips = db.execute("""SELECT DISTINCT src_ip FROM sessions WHERE src_ip IS NOT NULL
        AND src_ip NOT IN (SELECT indicator FROM geo)""").fetchall()
    added = 0
    for (ip,) in ips:
        if not ipaddress.ip_address(ip).is_global:
            continue  # private addresses have no location
        try:
            data = lookup(ip)
        except (OSError, ValueError) as error:
            print(f"{ip}: lookup failed ({error})")
            continue
        if data.get("status") == "success":
            with db:
                db.execute("INSERT INTO geo VALUES(?,?,?,?,?)",
                           (ip, data["countryCode"], data["lat"], data["lon"], data["as"]))
            added += 1
        time.sleep(2)  # stay under the free rate limit
    print(f"located {added} new public IPs")


if __name__ == "__main__":
    main()
