# Invoke-CredentialTests-DCCleanup.ps1
# Last step of the credential_access suite: removes the temporary svc_rc4test account created by
# Invoke-CredentialTests-DC.ps1 and checks that nothing is left. Run on DC01 as FTOU7\Administrator.

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
if (Get-ADUser -Filter "sAMAccountName -eq 'svc_rc4test'") { Remove-ADUser -Identity 'svc_rc4test' -Confirm:$false }
$left = @(Get-ADUser -Filter "sAMAccountName -eq 'svc_rc4test'") + @(Get-ScheduledTask -TaskName 'LabDirSyncTest' -ErrorAction SilentlyContinue)
if ($left | Where-Object { $_ }) { 'WARNING leftovers found' } else { 'cleanup verified: svc_rc4test deleted, no test task left' }
