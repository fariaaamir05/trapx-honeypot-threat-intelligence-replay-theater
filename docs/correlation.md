# NexTrace: Unified Correlation

## Purpose
Show one SSH connection as seen by Cowrie, Suricata and Windows Sysmon.

## Matching rules (web/correlate.py)
| Source | Matched on | Time window (from Cowrie connect) |
|---|---|---|
| Suricata | source IP, source port, destination port 2222 | 30 seconds (flow start) |
| Sysmon (event ID 3) | source IP, source port, destination port 2222 | 120 seconds |

## Where to see it
- `/correlation`: all Cowrie sessions with their matches
- Replay page: "Network record (Suricata)" section

## Test (29 December 2026, local time)
Sessions `fcf761afb233` (port 62464) and `5bd40e5ceb1d` (port 49695) matched Cowrie, Suricata (flow, ssh) and Sysmon (ssh.exe) on the attack laptop.

## Limitations
- Sysmon and Suricata imports are manual
- "Matched" counts Suricata matches only
- The replay page does not yet show the Sysmon process
- Sessions recorded before a tool was capturing show no match
- A match shows the records describe the same connection, not that it was malicious
