<#
.SYNOPSIS
  Runs the Atomic Red Team tests listed in atomic-tests.json, one by one, with their own cleanup.
.DESCRIPTION
  The commands are the official ones with their default arguments (source and commit are in the JSON file).
  Each test runs in its own cmd.exe or powershell.exe, like the official runner does.
  Prints one line per test with its UTC start and end, used to match alerts to tests.
  Lab workstation only. Take a snapshot first and keep Microsoft Defender on.
#>
param(
    [ValidateSet('A', 'B')] [string]$Set = 'A',
    [string]$Path = (Join-Path $PSScriptRoot 'atomic-tests.json'),
    [int]$GapSeconds = 8
)
if ($env:COMPUTERNAME -ne 'WS01') { throw 'This script runs on the lab workstation WS01 only.' }
if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'Microsoft Defender must be on.' }

$work = 'C:\LabScripts\edr\atomic-work'
New-Item -ItemType Directory -Force $work | Out-Null

function Invoke-Step([string]$Executor, [string]$Command) {
    if (-not $Command) { return '' }
    if ($Executor -eq 'command_prompt') {
        $exe = "$env:windir\System32\cmd.exe"
        $arguments = '/c ' + (($Command -split "\r?\n" | Where-Object { $_.Trim() }) -join ' & ')
    } else {
        $exe = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
        $arguments = '-NoProfile -Command "& {' + $Command.Replace('"', '\"') + '}"'
    }
    try {
        $p = Start-Process $exe $arguments -WorkingDirectory $work -PassThru -NoNewWindow -ErrorAction Stop `
            -RedirectStandardOutput "$work\out.txt" -RedirectStandardError "$work\err.txt"
    } catch { return "did not start: $("$_".Trim())" }   # Defender blocks some command lines before they start
    $null = $p.Handle
    if (-not $p.WaitForExit(60000)) { $p.Kill(); return 'timeout' }
    $err = "$(Get-Content "$work\err.txt" -TotalCount 2)".Trim() -replace ',', ';'
    "exit $($p.ExitCode) $($err.Substring(0, [Math]::Min(110, $err.Length)))"
}

$data = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($t in $data.tests | Where-Object { $_.set -eq $Set }) {
    $start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $result = Invoke-Step $t.executor $t.command
    $end = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    "$start,$end,$($t.set),$($t.rule),$($t.technique),$($t.test),$result"
    Start-Sleep -Seconds 2
    $null = Invoke-Step $t.executor $t.cleanup
    Start-Sleep -Seconds $GapSeconds
}
Remove-Item $work -Recurse -Force
