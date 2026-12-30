# NexTrace: Overview

NexTrace is a honeypot threat intelligence replay theater for a local lab. It records an SSH session in a Cowrie honeypot and links it to network and Windows records of the same connection.

## Architecture
    Attack laptop (Sysmon) ---ssh:2222---> Kali: Cowrie (Docker) + Suricata
                                             |
                          ingestion scripts -> replay.db -> Flask web app

| Source | Records | Import |
|---|---|---|
| Cowrie | logins and commands | `python3 ingestion/watch.py` (automatic) |
| Suricata | network events | `python3 ingestion/suricata_ingest.py /var/log/suricata/eve.json` |
| Sysmon | processes and connections | export on Windows, then `python3 ingestion/sysmon_ingest.py <file>` |

## Running a test (Kali, project folder)
    sudo COWRIE_BIND=<kali-ip> docker compose up -d
    sudo suricata -c /etc/suricata/suricata.yaml -i eth0 \
      --set 'vars.address-groups.HOME_NET=[192.168.56.0/24,192.168.100.0/24]'
    python3 ingestion/watch.py
    python3 web/app.py

Run the last three in separate terminals. Open http://127.0.0.1:5000.

## Pages added for steps 4 to 7
- `/network`: Suricata events
- `/sysmon`: Windows events
- `/correlation`: sessions matched across tools
- Session replay: unified timeline with colours and source filters

## Safety
- Run only on a network and machines you own or have permission to use
- Do not port-forward the honeypot; stop it after testing (`sudo docker compose down`)
- Do not commit `replay.db`, logs or Sysmon exports

## Limitations
- `watch.py` imports Suricata and any `~/sysmon-*.jsonl` automatically; on the attack laptop, run `tools/send_sysmon.ps1`
- Sending from the attack laptop needs SSH on Kali; stop it afterwards
- Laptop clocks can differ, which shifts Sysmon times
- A match shows the records describe the same connection, not that it was malicious

## More detail
`suricata.md`, `sysmon.md`, `correlation.md`
