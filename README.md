# NexTrace: Honeypot, Threat Intelligence and Attack Replay Theater

Cowrie captures SSH sessions. NexTrace stores them in SQLite, extracts indicators,
checks them with AbuseIPDB and VirusTotal, and replays each session in a web page.
This is a lab project: keep the honeypot and web app on your own machine.

## Setup (Kali or Ubuntu)
    sudo apt install -y docker.io docker-compose python3-flask git
    mkdir -p data/log data/downloads data/tty
    chmod 777 data/log data/downloads data/tty   # lab only
    cp -n .env.example .env                      # then add your API keys
    sudo docker compose up -d

## Run (from the project folder)
    ssh -p 2222 pi@localhost                     # test login, password: raspberry
    python3 ingestion/ingest.py
    python3 ingestion/reconstruct.py
    python3 enrichment/worker.py
    python3 web/app.py                           # http://127.0.0.1:5000

Automatic mode: run `python3 ingestion/watch.py` in a second terminal.

Optional demo data (invented, labelled SAMPLE): `python3 sample/load_samples.py`
Location lookup for public IPs: `python3 enrichment/geoip.py`

## Network, Windows and correlation
NexTrace also records Suricata network events and Windows Sysmon events, matches them
to Cowrie sessions, and shows a unified timeline on each replay page.
Pages: `/network`, `/sysmon`, `/correlation`.

For a two-laptop test, the honeypot listens on your lab network. Use only a network
and machines you have permission to use, and stop it afterwards.

See [docs/overview.md](docs/overview.md) for how to run it.

## Tests
    python3 -m unittest discover -s tests -v

## Limitations
Local lab only, polling every few seconds, rule-based verdicts.
