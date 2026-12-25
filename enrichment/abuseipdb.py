import json
import urllib.parse
import urllib.request


def check_ip(ip, key):
    """Return (score 0-100, tags, verdict). Malicious >= 50, suspicious >= 25."""
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip})
    req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as response:
        data = json.load(response)["data"]
    score = data["abuseConfidenceScore"]
    tags = (f"country={data.get('countryCode')}; isp={data.get('isp')}; "
            f"tor={data.get('isTor')}")
    verdict = "malicious" if score >= 50 else "suspicious" if score >= 25 else "clean"
    return score, tags, verdict
