"""Process new honeypot activity automatically. Stop with Ctrl+C.

Run from the project folder: python3 ingestion/watch.py
"""
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECONDS = 3
ENRICH = ["enrichment/worker.py", "enrichment/otx.py", "enrichment/geoip.py"]
wanted = threading.Event()  # set when there are new indicators to look up


def run(script, cwd):
    return subprocess.run([sys.executable, str(ROOT / script)], cwd=cwd,
                          capture_output=True, text=True)


def step(script, cwd):
    result = run(script, cwd)
    if result.returncode:
        print(f"{script} failed: {(result.stderr.strip().splitlines() or ['?'])[-1]}")
    elif "error" in result.stdout:
        print("\n".join(line for line in result.stdout.splitlines() if "error" in line))


def enricher(cwd):
    """Look up threat intelligence in the background: it can take minutes."""
    while True:
        wanted.wait()
        wanted.clear()
        for script in ENRICH:
            step(script, cwd)


def cycle(cwd, first=False, enrich=True):
    """One pass. Return True if something was processed."""
    result = run("ingestion/ingest.py", cwd)
    if result.returncode:
        print((result.stderr.strip().splitlines() or ["ingestion failed"])[-1])
        return False
    if "ingested 0 " in result.stdout and not first:
        return False
    print(time.strftime("%H:%M:%S"), result.stdout.strip())
    step("ingestion/reconstruct.py", cwd)
    if enrich:
        wanted.set()
    return True


def main():
    print(f"watching every {SECONDS} seconds (Ctrl+C to stop)")
    first = True
    heartbeat = Path("data/watcher.heartbeat")  # the Live page reads its age
    threading.Thread(target=enricher, args=(Path.cwd(),), daemon=True).start()
    try:
        while True:
            cycle(Path.cwd(), first)
            if Path("data/log/cowrie.json").is_file():
                heartbeat.touch()
            first = False
            time.sleep(SECONDS)
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
