# Suspicious Encoded PowerShell

## Threat
Attackers hide PowerShell commands by Base64-encoding them and passing them with -EncodedCommand, evading simple inspection. Sysmon process-creation events (Event ID 1) capture the full command line, so the encoded blob is visible.

## MITRE ATT&CK
- T1059.001 — Command and Scripting Interpreter: PowerShell
- T1027 — Obfuscated Files or Information

## Data source
`index=wineventlog`, `source="WinEventLog:Microsoft-Windows-Sysmon/Operational"`, Event ID 1 (process creation).

## Detection (SPL)
    index=wineventlog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    | search CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*" OR CommandLine="*FromBase64String*"
    | table _time, Computer, User, ParentImage, Image, CommandLine

## Why it's built this way
- EventCode=1 is Sysmon process creation, which records every program launched with its full command line and its parent process.
- -enc / -EncodedCommand / FromBase64String are the common markers of encoded or in-memory PowerShell.
- table surfaces who ran it (User), what launched it (ParentImage), and the encoded payload (CommandLine).

## Simulation
A benign encoded command run on win-target to produce the technique safely:

    $cmd = 'Write-Host "SOC lab test - encoded powershell"'
    $bytes = [System.Text.Encoding]::Unicode.GetBytes($cmd)
    $enc = [Convert]::ToBase64String($bytes)
    powershell.exe -EncodedCommand $enc

## Result
One row: powershell.exe as Image and ParentImage, user win-target\labadmin, with the Base64 string in CommandLine.

## Screenshot
![Encoded PowerShell](../screenshots/08-encoded-powershell.png)
