"""Give every unique indicator a verdict, asking each API only once.

python3 enrichment/worker.py                 # indicators from your sessions
python3 enrichment/worker.py ip 1.1.1.1      # test one value (ip, hash or url)
"""
import ipaddress
import os
import sqlite3
import sys
import time
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

import abuseipdb
import virustotal

ROOT = Path(__file__).resolve().parents[1]


def load_env():
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            name, sep, value = line.partition("=")
            if sep:
                os.environ.setdefault(name.strip(), value.strip())


def lookup(kind, value):
    if kind == "ip":
        return "abuseipdb", abuseipdb.check_ip(value, os.environ["ABUSEIPDB_API_KEY"])
    result = virustotal.check(kind, value, os.environ["VT_API_KEY"])
    time.sleep(15)  # free tier: 4 requests per minute
    return "virustotal", result


def enrich(db, kind, value, fetch=lookup):
    """Return (row, was_cached). row = (source, score, tags, verdict)."""
    db.execute("""CREATE TABLE IF NOT EXISTS indicators(
        indicator TEXT, type TEXT, source TEXT, score INTEGER, tags TEXT,
        verdict TEXT, last_seen TEXT, PRIMARY KEY(indicator, type))""")
    row = db.execute("SELECT source,score,tags,verdict FROM indicators "
                     "WHERE indicator=? AND type=?", (value, kind)).fetchone()
    if row:
        return row, True
    if kind == "ip" and not ipaddress.ip_address(value).is_global:
        row = ("local", None, "private or reserved address", "skipped")
    else:
        source, result = fetch(kind, value)
        row = (source, *result)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db:
        db.execute("INSERT INTO indicators VALUES(?,?,?,?,?,?,?)", (value, kind, *row, now))
    return row, False


def main():
    load_env()
    db = sqlite3.connect(os.environ.get("TRAPX_DB", "replay.db"))
    if len(sys.argv) == 3:
        todo = [(sys.argv[1], sys.argv[2])]
    elif not db.execute("SELECT 1 FROM sqlite_master WHERE name='session_indicators'").fetchone():
        sys.exit("no indicators yet: run ingestion, then reconstruct.py")
    else:
        todo = db.execute("SELECT DISTINCT type, indicator FROM session_indicators").fetchall()
    for kind, value in todo:
        try:
            (source, score, tags, verdict), cached = enrich(db, kind, value)
        except urllib.error.HTTPError as error:
            print(f"{kind} {value!r}: API error {error.code}")
            if error.code in (401, 429):  # bad key or limit reached
                break
            continue
        except KeyError as error:
            print(f"{kind} {value!r}: missing {error} (check your .env file)")
            continue
        except ValueError as error:
            print(f"{kind} {value!r}: invalid value or response ({error})")
            continue
        except OSError as error:  # no network, or a timeout
            print(f"{kind} {value!r}: network error ({error})")
            continue
        print(f"{verdict:10} {kind:4} {value!r}\n           {source}, score={score}, "
              f"{tags}{' [cached]' if cached else ''}")


if __name__ == "__main__":
    main()
