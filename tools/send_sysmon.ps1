# Run on the attack laptop in PowerShell as administrator.
# Sends only ssh.exe records for the honeypot port to Kali.
param(
    [Parameter(Mandatory = $true)][string]$Kali,
    [string]$User = "kali",
    [int]$Port = 2222
)

$out = Join-Path $HOME "Downloads\sysmon-laptop2.jsonl"
$lines = Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 3 } -MaxEvents 20000 -ErrorAction Stop |
    ForEach-Object {
        $x = [xml]$_.ToXml()
        $o = [ordered]@{ event_id = $_.Id; record_id = $_.RecordId; computer = $_.MachineName }
        foreach ($d in $x.Event.EventData.Data) { $o[$d.Name] = $d.'#text' }
        $isSsh = $o['Image'] -like '*\ssh.exe'
        $connection = $_.Id -eq 3 -and $o['DestinationPort'] -eq "$Port"
        $process = $_.Id -eq 1 -and $o['CommandLine'] -match "\b$Port\b"
        if ($isSsh -and ($connection -or $process)) { $o | ConvertTo-Json -Compress }
    }

if (-not $lines) {
    Write-Host "No ssh.exe records for port $Port found. Connect first, then run this again."
    exit 1
}
$lines | Set-Content $out -Encoding UTF8
Write-Host "Sending $(@($lines).Count) records to $Kali ..."
scp $out "${User}@${Kali}:/home/${User}/"
