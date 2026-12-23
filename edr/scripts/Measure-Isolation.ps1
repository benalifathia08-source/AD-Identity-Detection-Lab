# Measure-Isolation.ps1
# Runs on WS01 while it is isolated from the EDR console, and logs what the host can still reach.
# Isolation cuts SSH, so the probe runs as a temporary scheduled task and writes to a local file.
#   Start:   .\Measure-Isolation.ps1 -Start [-Seconds 180]
#   Read:    Get-Content C:\LabScripts\edr\isolation.csv
#   Clean:   .\Measure-Isolation.ps1 -Clean

param([switch]$Start, [switch]$Clean, [switch]$Probe, [int]$Seconds = 180)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'WS01') { throw "This script only runs on WS01 (this is $env:COMPUTERNAME)." }
$task = 'LAB-EDR-IsolationProbe'
$log  = 'C:\LabScripts\edr\isolation.csv'

function Test-Port([string]$Address, [int]$Port) {
    $client = New-Object Net.Sockets.TcpClient
    try   { $client.ConnectAsync($Address, $Port).Wait(700) -and $client.Connected }
    catch { $false }
    finally { $client.Dispose() }
}

if ($Start) {
    $arg = "-NoProfile -File `"$PSCommandPath`" -Probe -Seconds $Seconds"
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $task
    "Probe started for $Seconds s."
}
elseif ($Probe) {
    'utc,dc01_ldap,internet_https' | Set-Content $log
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        $row = '{0:yyyy-MM-ddTHH:mm:ssZ},{1},{2}' -f (Get-Date).ToUniversalTime(), (Test-Port '192.168.145.10' 389), (Test-Port '1.1.1.1' 443)
        $row | Add-Content $log
        Start-Sleep -Seconds 2
    }
}
elseif ($Clean) {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    'Probe task removed.'
}
