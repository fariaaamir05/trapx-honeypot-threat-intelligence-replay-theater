# NexTrace: Windows Sysmon Monitoring

## Purpose
Show process and network activity from a Windows lab laptop.

## Flow
    Sysmon 15.21 (laptop 1) -> PowerShell export (JSON lines)
      -> copied to Kali -> ingestion/sysmon_ingest.py -> replay.db (sysmon_events)
      -> web app: http://127.0.0.1:5000/sysmon

## Events used
- ID 1: process creation
- ID 3: network connection

The existing Sysmon configuration was kept.

## Export (administrator PowerShell)
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3} -MaxEvents 200 | ForEach-Object {
      $x = [xml]$_.ToXml()
      $o = [ordered]@{ event_id = $_.Id; record_id = $_.RecordId; computer = $_.MachineName }
      foreach ($d in $x.Event.EventData.Data) { $o[$d.Name] = $d.'#text' }
      $o | ConvertTo-Json -Compress
    } | Set-Content "$HOME\Downloads\sysmon-export.jsonl" -Encoding UTF8

## Import (Kali)
    python3 ingestion/sysmon_ingest.py ~/sysmon-export.jsonl

## Test (29 December 2026, local time)
200 events imported: 62 processes and 138 network connections. The dashboard showed them.

## Privacy
Events contain usernames, paths and command lines. Do not commit exports or `replay.db`.

## Limitations
- Export, copy and import are manual
- Only laptop 1 is monitored
- The page shows up to 200 events
- Not yet correlated with Cowrie or Suricata
