import base64
import json
import urllib.error
import urllib.request


def check(kind, value, key):
    """kind is 'hash' or 'url'. Return (detections, tags, verdict).
    Malicious >= 5 detections, suspicious >= 1. Lookup only, nothing is uploaded."""
    if kind == "hash":
        path = "files/" + value
    else:
        path = "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    req = urllib.request.Request("https://www.virustotal.com/api/v3/" + path,
                                 headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            attrs = json.load(response)["data"]["attributes"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None, "not known to VirusTotal", "unknown"
        raise
    stats = attrs.get("last_analysis_stats", {})
    bad, maybe = stats.get("malicious", 0), stats.get("suspicious", 0)
    family = attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "")
    tags = f"detections={bad}/{sum(stats.values())}; family={family or '-'}"
    verdict = "malicious" if bad >= 5 else "suspicious" if bad or maybe else "clean"
    return bad, tags, verdict
