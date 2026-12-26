"""Rule-based MITRE ATT&CK mapping. Each result points to the events that caused it."""
import re

START = r"(?:^|[;&|]\s*)(?:sudo\s+)?"  # the command itself, not a word inside another

COMMAND_RULES = [  # id, name, pattern
    ("T1033", "System Owner/User Discovery", START + r"(?:whoami|id|who|w)(?=\s|$|[;&|])"),
    ("T1082", "System Information Discovery", START + r"(?:uname|lscpu|hostnamectl)\b"),
    ("T1087.001", "Account Discovery: Local Account", r"/etc/passwd\b"),
    ("T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", r"/etc/shadow\b"),
    ("T1105", "Ingress Tool Transfer", START + r"(?:wget|curl|tftp)\s"),
    ("T1222.002", "Linux File and Directory Permissions Modification", START + r"chmod\s+\+x\b"),
    ("T1053.003", "Scheduled Task/Job: Cron", START + r"crontab\s+(?!-l)"),
    ("T1098.004", "SSH Authorized Keys", r">\s*\S*authorized_keys\b"),
]
FAILED_LOGINS = 3  # fewer than this is treated as a typing mistake


def map_session(events):
    """events: Cowrie dicts in time order. Return techniques in order of first evidence."""
    found = {}

    def add(technique, name, number):
        entry = found.setdefault(technique, {"id": technique, "name": name, "events": []})
        entry["events"].append(number)

    failed = []
    for number, e in enumerate(events):
        kind = e.get("eventid", "")
        if kind == "cowrie.login.failed":
            failed.append(number)
        elif kind == "cowrie.login.success":
            add("T1078", "Valid Accounts", number)
        elif kind == "cowrie.command.input":
            for technique, name, pattern in COMMAND_RULES:
                if re.search(pattern, str(e.get("input", "")).strip()):
                    add(technique, name, number)
        elif kind == "cowrie.session.file_download" and e.get("url"):
            add("T1105", "Ingress Tool Transfer", number)
    if len(failed) >= FAILED_LOGINS:
        for number in failed:
            add("T1110.001", "Brute Force: Password Guessing", number)
    return sorted(found.values(), key=lambda t: t["events"][0])
