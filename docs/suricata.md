# NexTrace: Suricata Network Monitoring

## Purpose
Suricata records network activity alongside the Cowrie SSH honeypot. The two have separate ingestion pipelines and database tables, and are not yet correlated.

## Architecture
    Network traffic -> Suricata 8.0.8 -> /var/log/suricata/eve.json
      -> ingestion/suricata_ingest.py -> replay.db (suricata_events)
      -> web app: http://127.0.0.1:5000/network

The ingestion script saves its read position (table `suricata_offsets`), so lines are not imported twice.

## Configuration
- File: `/etc/suricata/suricata.yaml`
- `HOME_NET`: `192.168.56.0/24` in the file; `192.168.100.0/24` is added at start-up for two-laptop tests
- Interfaces used: `eth1` (host-only), `eth0` (two-laptop tests)
- Output: EVE JSON

## Running it
    sudo suricata -c /etc/suricata/suricata.yaml -i eth0 \
      --set 'vars.address-groups.HOME_NET=[192.168.56.0/24,192.168.100.0/24]'
    python3 ingestion/suricata_ingest.py /var/log/suricata/eve.json
    python3 web/app.py

## Dashboard
Counters, event distribution chart, event table, search and filters (All, Alerts, Flows, DNS, HTTP).

## Two-laptop test (28 December 2026)
- Windows laptop `192.168.100.64`, Kali `192.168.100.65`
- Suricata recorded ICMP and TCP port 2222 flows from the laptop
- Cowrie recorded the `pi` login and the commands typed
- Result: passed

## Issue found and fixed
Flow records appeared twice because `flow` was listed twice in the EVE event types. The extra entry was commented out, a new SSH flow then appeared once, and old duplicate rows were removed.

## Limitations
- Import is manual
- Search covers only the events loaded on the page (the newest ones), not the whole database
- Alerts seen so far were expected lab and informational detections; no confirmed malicious activity
- "Priority 1" is the rule's priority, not proof of an attack
- No correlation with Cowrie sessions yet
