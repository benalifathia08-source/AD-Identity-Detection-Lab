<#
.SYNOPSIS
  Starts a harmless three-level process tree (cmd > cmd > ping) for the EDR kill test.
.DESCRIPTION
  The tree only pings this computer, and ends by itself after 10 minutes if nobody kills it.
  Start one tree at a time: trees started close together by the same parent got the same process
  identifier (atom) in LimaCharlie, and one deny_tree command then ended all of them.
  -Status lists the processes that are still running. Lab workstation only.
#>
param([switch]$Status)
if ($env:COMPUTERNAME -ne 'WS01') { throw 'This script runs on the lab workstation WS01 only.' }
if (-not $Status) {
    $r = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{
        CommandLine = 'cmd.exe /c "title edr-kill-test & cmd.exe /c ping.exe -n 600 127.0.0.9"' }
    if ($r.ReturnValue -ne 0) { throw "Could not start the tree (code $($r.ReturnValue))." }
    Start-Sleep -Seconds 2
}
"$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) processes in the test tree:"
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*127.0.0.9*' -and $_.ProcessId -ne $PID } |
    Select-Object ProcessId, ParentProcessId, Name, CommandLine | Format-Table -AutoSize -Wrap | Out-String -Width 160
