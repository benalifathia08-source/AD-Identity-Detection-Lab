# Install-EdrSensor.ps1
# Installs the LimaCharlie sensor on the lab workstation (WS01 only).
# The installation key is typed or pasted at a hidden prompt: it is never stored, logged or shown by this script.
# It does appear briefly in the installer's command line, so delete the key in the web app once the sensor is enrolled.

$ErrorActionPreference = 'Stop'
$exe = 'C:\LabScripts\edr\rphcp.exe'

if ($env:COMPUTERNAME -ne 'WS01') { throw "This script only runs on WS01 (this is $env:COMPUTERNAME)." }
if (Get-Service rphcpsvc -ErrorAction SilentlyContinue) { throw 'The sensor is already installed.' }

$sig = Get-AuthenticodeSignature $exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O="Refraction Point, Inc"') {
    throw "Installer signature check failed: $($sig.Status)"
}

$secure = Read-Host 'Paste the installation key, then press Enter (it stays hidden)' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try     { $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr).Trim() }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
if ($key.Length -lt 40) { throw 'That does not look like an installation key (too short).' }

& $exe -i $key | Out-Null
$key = $null
Start-Sleep -Seconds 5
$svc = Get-Service rphcpsvc -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') { 'Sensor installed and running.' }
else { throw 'The sensor service is not running. Check the key and try again.' }
