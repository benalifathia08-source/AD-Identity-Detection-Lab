# Invoke-EdrSimulations.ps1
# Six harmless attack simulations, six benign twins and four evasion variants for the EDR rules.
# Runs on WS01 only, in an elevated PowerShell (the twins write to Program Files).
#
#   .\Invoke-EdrSimulations.ps1 -Set Attack            # all six simulations
#   .\Invoke-EdrSimulations.ps1 -Set Benign            # all six twins
#   .\Invoke-EdrSimulations.ps1 -Set Evasion           # S1, S3, S4 and S5, written to slip past the first rules
#   .\Invoke-EdrSimulations.ps1 -Set Attack -Only S4
#   .\Invoke-EdrSimulations.ps1 -Clean                 # remove everything the tests create
#
# Safety: no payloads, no exploit code, no credential access. The "payload" only writes a line to a text
# file. Persistence entries point to that same harmless script. Run -Clean afterwards to remove them.
# Microsoft Defender stays on: if it blocks a step, that is recorded, never bypassed.

param(
    [ValidateSet('Attack', 'Benign', 'Evasion')] [string] $Set,
    [ValidateSet('S1', 'S2', 'S3', 'S4', 'S5', 'S6')] [string[]] $Only = @('S1', 'S2', 'S3', 'S4', 'S5', 'S6'),
    [switch] $Clean
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'WS01') { throw "This script only runs on WS01 (this is $env:COMPUTERNAME)." }

$tmp    = Join-Path $env:LOCALAPPDATA 'Temp\edr-lab'      # user-writable, like a real dropper would use
$good   = 'C:\Program Files\EdrLab'                       # admin-writable only
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$fake   = 'C:\System32'                                   # looks like the Windows folder, but is not
$pdata  = 'C:\ProgramData\EdrLab'
$tasks  = 'LabUpdaterTask', 'LabInventoryTask', 'LabEvasionTask'

function Remove-LabArtifacts {
    foreach ($n in 'LabUpdater', 'LabInventory') { Remove-ItemProperty $runKey -Name $n -ErrorAction SilentlyContinue }
    foreach ($t in $tasks) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $t -Confirm:$false }
    }
    foreach ($d in $tmp, $good, $pdata) { if (Test-Path $d) { Remove-Item $d -Recurse -Force } }
    # only the file this script puts there, and the folder only if nothing else is in it
    if (Test-Path "$fake\svchost.exe") { Remove-Item "$fake\svchost.exe" -Force }
    if ((Test-Path $fake) -and -not (Get-ChildItem $fake -Force)) { Remove-Item $fake }
}
if ($Clean) { Remove-LabArtifacts; 'Clean.'; return }
if (-not $Set) { throw 'Pass -Set Attack, -Set Benign, -Set Evasion or -Clean.' }

New-Item -ItemType Directory -Force $tmp, $good | Out-Null
"Add-Content `"$tmp\marker.txt`" 'payload ran'" | Set-Content "$tmp\payload.ps1"
"Get-Date | Out-Null"                             | Set-Content "$good\inventory.ps1"

$attack = [ordered]@{
    S1 = {  # T1059.001 / T1059.005: a script host starts encoded PowerShell (typical malicious attachment)
        $code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Add-Content '$tmp\marker.txt' 'S1'"))
        "CreateObject(""WScript.Shell"").Run ""powershell.exe -NoProfile -EncodedCommand $code"", 0, True" |
            Set-Content "$tmp\invoice.vbs"
        & "$env:WINDIR\System32\cscript.exe" //nologo "$tmp\invoice.vbs"
    }
    S2 = {  # T1547.001: Run key pointing to a user-writable folder (written through the API, not reg.exe)
        New-ItemProperty $runKey -Name 'LabUpdater' -Value "powershell.exe -File `"$tmp\payload.ps1`"" -Force | Out-Null
    }
    S3 = {  # T1053.005: scheduled task that runs a script from a user-writable folder
        schtasks.exe /create /tn LabUpdaterTask /tr "powershell.exe -NoProfile -File $tmp\payload.ps1" /sc once /st 23:59 /f
    }
    S4 = {  # T1036.005: a program using a Windows process name from the wrong folder
        Copy-Item "$env:WINDIR\System32\whoami.exe" "$tmp\svchost.exe" -Force
        & "$tmp\svchost.exe"
    }
    S5 = {  # T1105: built-in tools used as downloaders (local web server on this VM, harmless text content).
            # certutil first (Defender blocks it before it starts), then curl, as an attacker would try next.
        $job = Start-Job { $l = New-Object Net.HttpListener; $l.Prefixes.Add('http://127.0.0.1:8099/'); $l.Start()
            $c = $l.GetContextAsync(); if ($c.Wait(12000)) { $b = [Text.Encoding]::ASCII.GetBytes('harmless'); $r = $c.Result.Response
            $r.OutputStream.Write($b, 0, $b.Length); $r.Close(); Start-Sleep 1 }; $l.Stop() }
        Start-Sleep 3
        try { certutil.exe -urlcache -split -f http://127.0.0.1:8099/update.txt "$tmp\update.txt" }
        catch { 'S5: certutil was blocked by Microsoft Defender' | Add-Content "$tmp\notes.txt" }
        try { & "$env:WINDIR\System32\curl.exe" -s -m 8 -o "$tmp\update.ps1" http://127.0.0.1:8099/update.ps1 }
        finally { Stop-Job $job; Remove-Job $job -Force }
    }
    S6 = {  # T1087 / T1069 / T1082 / T1016: burst of discovery commands from one parent
        "@echo off`r`nwhoami /all`r`nnet user`r`nnet localgroup administrators`r`nipconfig /all`r`nnltest /dclist:ftou7.internal`r`nsysteminfo" |
            Set-Content "$tmp\recon.cmd" -Encoding ascii
        cmd.exe /c "$tmp\recon.cmd" | Out-Null
    }
}
$benign = [ordered]@{
    S1 = {  # same parent as the attack (a script host starts PowerShell), but with a readable script file
        "CreateObject(""WScript.Shell"").Run ""powershell.exe -NoProfile -File """"$good\inventory.ps1"""""", 0, True" |
            Set-Content "$good\inventory.vbs"
        & "$env:WINDIR\System32\cscript.exe" //nologo "$good\inventory.vbs"
    }
    S2 = {  # an installed program (admin-only folder) registers itself at sign-in; reg.exe stands in for its installer
        Copy-Item "$env:WINDIR\System32\reg.exe" "$good\setup.exe" -Force
        New-Item -ItemType Directory -Force "$good\en-US" | Out-Null
        Copy-Item "$env:WINDIR\System32\en-US\reg.exe.mui" "$good\en-US\setup.exe.mui" -Force -ErrorAction SilentlyContinue
        & "$good\setup.exe" add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v LabInventory /d "$good\inventory.ps1" /f
    }
    S3 = { schtasks.exe /create /tn LabInventoryTask /tr "$env:WINDIR\System32\cleanmgr.exe /verylowdisk" /sc once /st 23:59 /f }
    S4 = { & "$env:WINDIR\System32\svchost.exe" }           # the real one, from the right folder (exits at once)
    S5 = { certutil.exe -hashfile "$good\inventory.ps1" SHA256
           & "$env:WINDIR\System32\curl.exe" -s -m 3 -o "$tmp\report.txt" http://127.0.0.1:8099/report.txt }
    S6 = { cmd.exe /c whoami }
}

$evasion = [ordered]@{   # gaps found when the first version of the rules was reviewed
    S1 = {  # the encoded command in quotes
        $code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Add-Content '$tmp\marker.txt' 'E1'"))
        "CreateObject(""WScript.Shell"").Run ""powershell.exe -NoProfile -EncodedCommand """"$code"""""", 0, True" |
            Set-Content "$tmp\invoice2.vbs"
        & "$env:WINDIR\System32\cscript.exe" //nologo "$tmp\invoice2.vbs"
    }
    S3 = {  # a task that runs from ProgramData
        New-Item -ItemType Directory -Force $pdata | Out-Null
        Copy-Item "$tmp\payload.ps1" $pdata
        schtasks.exe /create /tn LabEvasionTask /tr "powershell.exe -NoProfile -File $pdata\payload.ps1" /sc once /st 23:59 /f
    }
    S4 = {  # C:\System32 instead of C:\Windows\System32
        New-Item -ItemType Directory -Force $fake | Out-Null
        Copy-Item "$env:WINDIR\System32\whoami.exe" "$fake\svchost.exe" -Force
        & "$fake\svchost.exe"
    }
    S5 = {  # curl saves to the current folder, so no suspicious path in the command (nothing listens on the port)
        Push-Location $tmp
        try { & "$env:WINDIR\System32\curl.exe" -s -m 3 -O http://127.0.0.1:8099/tool.ps1 } finally { Pop-Location }
    }
}

$steps = switch ($Set) { 'Attack' { $attack } 'Benign' { $benign } 'Evasion' { $evasion } }
foreach ($id in $Only | Where-Object { $steps.Contains($_) }) {
    $start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $outcome = 'ran'
    $ErrorActionPreference = 'Continue'       # a warning on a native tool's stderr must not cut a step short
    try   { & $steps[$id] 2>&1 | Out-Null }
    catch { $outcome = "error: $($_.Exception.Message.Trim())" }
    '{0} {1} {2} {3}' -f $start, $Set.ToLower(), $id, $outcome
    Start-Sleep -Seconds 3
}
if (Test-Path "$tmp\notes.txt")  { Get-Content "$tmp\notes.txt" }
if (Test-Path "$tmp\update.ps1") { "S5: curl downloaded $((Get-Item "$tmp\update.ps1").Length) bytes" }
if (Test-Path "$tmp\marker.txt") { "marker: $((Get-Content "$tmp\marker.txt") -join ', ')" }
