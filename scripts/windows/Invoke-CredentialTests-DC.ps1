# Invoke-CredentialTests-DC.ps1
# DC01 part of the credential_access suite (rules 100600-100699). Run on DC01 as FTOU7\Administrator,
# before Invoke-CredentialTests-WS.ps1. Invoke-CredentialTests-DCCleanup.ps1 removes what this creates.
#   - creates svc_rc4test: a temporary service account with an SPN that still allows only RC4, like a
#     legacy service account (the lab's real SPN accounts are AES-only since the hardening)
#   - DCSync: reads svc_rc4test through the directory replication (DirSync) control, asking for its
#     password attributes the way DCSync tools do. The DC checks "Replicating Directory Changes" (4662 ->
#     100630) and, for the secrets, "Replicating Directory Changes All" (4662 -> 100631). Only the attribute
#     NAMES are counted; values are discarded, and the account is deleted by the cleanup step anyway.
#     Negative: the same request as SYSTEM, i.e. by the DC's own computer account (normal replication)
#   - negative for password spraying: ONE account failing 4 times (a user mistyping a password)
# Passwords are random and never displayed; the junk passwords are valid for nothing.

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
Add-Type -AssemblyName System.DirectoryServices.Protocols
function Step($msg) { '{0} {1}' -f (Get-Date -Format HH:mm:ss), $msg }
function New-RandomPassword {
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    'Aa1!' + [Convert]::ToBase64String($bytes)
}
$domainDN = (Get-ADDomain).DistinguishedName
$root = "OU=FTOU7,$domainDN"

# --- Setup: temporary RC4-only service account
if (-not (Get-ADUser -Filter "sAMAccountName -eq 'svc_rc4test'")) {
    New-ADUser -Name 'svc_rc4test' -SamAccountName 'svc_rc4test' -Path "OU=Service Accounts,$root" -Enabled $true `
        -AccountPassword (ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force) `
        -ServicePrincipalNames 'HTTP/legacy-app.ftou7.internal' -Description 'Temporary detection test account'
}
Set-ADUser svc_rc4test -Replace @{ 'msDS-SupportedEncryptionTypes' = 4 }     # 4 = RC4 only
Step 'created svc_rc4test (SPN HTTP/legacy-app.ftou7.internal, RC4 only)'
Start-Sleep 2

# --- DCSync-style replication request as Administrator -> 4662 with the replication right GUID
$dirsync = @'
Add-Type -AssemblyName System.DirectoryServices.Protocols
$c = New-Object System.DirectoryServices.Protocols.LdapConnection('dc01.ftou7.internal')
$c.SessionOptions.ProtocolVersion = 3
$c.Bind()
$req = New-Object System.DirectoryServices.Protocols.SearchRequest('DOMAIN_DN', '(sAMAccountName=svc_rc4test)',
    [System.DirectoryServices.Protocols.SearchScope]::Subtree, [string[]]@('sAMAccountName', 'unicodePwd', 'supplementalCredentials'))
[void]$req.Controls.Add((New-Object System.DirectoryServices.Protocols.DirSyncRequestControl($null,
    [System.DirectoryServices.Protocols.DirectorySynchronizationOptions]::None)))
$resp = $c.SendRequest($req)
$names = @($resp.Entries | ForEach-Object { $_.Attributes.AttributeNames }) | Where-Object { $_ -in 'unicodepwd', 'supplementalcredentials' }
"DirSync returned $($resp.Entries.Count) object, secret attributes present: $($names.Count) (values discarded)"
$c.Dispose()
'@ -replace 'DOMAIN_DN', $domainDN
$r = & ([scriptblock]::Create($dirsync))
Step "DCSync-style DirSync as Administrator: $r"
Start-Sleep 2

# --- Negative: the same replication request as SYSTEM (DC01$) through a one-shot scheduled task
$dir = 'C:\LabScripts\run'
$file = Join-Path $dir 'dirsync-system.ps1'; $log = Join-Path $dir 'dirsync-system.log'
Set-Content -Path $file -Value $dirsync -Encoding UTF8
Remove-Item $log -ErrorAction SilentlyContinue
$action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command `"& '$file' *> '$log'`""
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'LabDirSyncTest' -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'LabDirSyncTest'
do { Start-Sleep -Seconds 2 } while ((Get-ScheduledTask -TaskName 'LabDirSyncTest').State -eq 'Running')
Unregister-ScheduledTask -TaskName 'LabDirSyncTest' -Confirm:$false
Step "negative: DirSync as SYSTEM (DC01`$): $(Get-Content $log -Raw)".Trim()
Remove-Item $file, $log -Force -ErrorAction SilentlyContinue
Start-Sleep 2

# --- Negative for spraying: one account, 4 failed attempts (Kerberos) -> 4 x 4771 for the same user
foreach ($i in 1..4) {
    $cred = New-Object Net.NetworkCredential('omar.chaabane', (New-RandomPassword), 'FTOU7')
    $conn = New-Object System.DirectoryServices.Protocols.LdapConnection('dc01.ftou7.internal')
    $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Kerberos
    try { $conn.Bind($cred); $res = 'unexpected success' } catch { $res = 'failed as expected' } finally { $conn.Dispose() }
    Step "negative: omar.chaabane attempt $i ($res)"
}
