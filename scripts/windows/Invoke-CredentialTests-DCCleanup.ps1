# Invoke-CredentialTests-DCCleanup.ps1
# Last step of the credential_access suite: removes the temporary svc_rc4test and svc_aestest accounts created by
# Invoke-CredentialTests-DC.ps1 and checks that nothing is left. Run on DC01 as FTOU7\Administrator.

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$test = 'svc_rc4test', 'svc_aestest'
foreach ($name in $test) {
    if (Get-ADUser -Filter "sAMAccountName -eq '$name'") { Remove-ADUser -Identity $name -Confirm:$false }
}
$left = @($test | ForEach-Object { Get-ADUser -Filter "sAMAccountName -eq '$_'" }) + @(Get-ScheduledTask -TaskName 'LabDirSyncTest' -ErrorAction SilentlyContinue)
if ($left | Where-Object { $_ }) { 'WARNING leftovers found' } else { 'cleanup verified: temporary accounts deleted, no test task left' }
