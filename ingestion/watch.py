"""Process new honeypot activity automatically. Stop with Ctrl+C.

Run from the project folder: python3 ingestion/watch.py
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECONDS = 10


def run(script, cwd):
    return subprocess.run([sys.executable, str(ROOT / script)], cwd=cwd,
                          capture_output=True, text=True)


def cycle(cwd, first=False, enrich=True):
    """One pass. Return True if something was processed."""
    result = run("ingestion/ingest.py", cwd)
    if result.returncode:
        print((result.stderr.strip().splitlines() or ["ingestion failed"])[-1])
        return False
    if "ingested 0 " in result.stdout and not first:
        return False
    print(time.strftime("%H:%M:%S"), result.stdout.strip())
    steps = ["ingestion/reconstruct.py"]
    if enrich:
        steps += ["enrichment/worker.py", "enrichment/otx.py", "enrichment/geoip.py"]
    for script in steps:
        step = run(script, cwd)
        if step.returncode:
            print(f"{script} failed: {(step.stderr.strip().splitlines() or ['?'])[-1]}")
        elif "error" in step.stdout:
            print("\n".join(line for line in step.stdout.splitlines() if "error" in line))
    return True


def main():
    print(f"watching every {SECONDS} seconds (Ctrl+C to stop)")
    first = True
    try:
        while True:
            cycle(Path.cwd(), first)
            first = False
            time.sleep(SECONDS)
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
