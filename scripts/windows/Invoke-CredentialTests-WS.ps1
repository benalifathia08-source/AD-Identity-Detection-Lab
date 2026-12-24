# Invoke-CredentialTests-WS.ps1
# Live test cases for the credential-access and lateral-movement rules (100600-100699), run on WS01 as a
# local administrator. Each step reproduces what an attacker's tool does on the wire, with nothing real:
#   - every "password" is 32 random characters generated here, never displayed and valid for nothing,
#     so all authentication attempts fail by design
#   - the AS-REP and service-ticket replies are discarded, never written to disk
#   - lockout is not a risk: the domain has no lockout threshold, and each account gets 1-10 attempts
# Steps that need a domain identity (service tickets, remote service creation) run as SYSTEM through a
# one-shot scheduled task, i.e. as the computer account WS01$, the way malware running as SYSTEM would.
# Needs the temporary accounts svc_rc4test and svc_aestest created by Invoke-CredentialTests-DC.ps1 (setup step).

$ErrorActionPreference = 'Stop'
function Step($msg) { '{0} {1}' -f (Get-Date -Format HH:mm:ss), $msg }
Add-Type -AssemblyName System.DirectoryServices.Protocols
$dc     = 'dc01.ftou7.internal'
$realm  = 'FTOU7.INTERNAL'

function New-JunkPassword {
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    [Convert]::ToBase64String($bytes)
}

# One failed LDAP bind with a junk password. Kerberos -> 4771 (pre-auth failed, 0x18) on the DC;
# Ntlm -> 4776 (credential validation failed, 0xC000006A) on the DC.
function Test-Bind([string]$User, [string]$Auth) {
    $cred = New-Object Net.NetworkCredential($User, (New-JunkPassword), 'FTOU7')
    $conn = New-Object System.DirectoryServices.Protocols.LdapConnection($dc)
    $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::$Auth
    $conn.SessionOptions.ProtocolVersion = 3
    try { $conn.Bind($cred); 'unexpected success' } catch { 'failed as expected' } finally { $conn.Dispose() }
}

# --- DER helpers for a raw Kerberos AS-REQ (RFC 4120) ---
function Get-DerLength([int]$n) {
    if ($n -lt 0x80) { return ,[byte[]]@($n) }
    if ($n -lt 0x100) { return ,[byte[]]@(0x81, $n) }
    ,[byte[]]@(0x82, ($n -shr 8), ($n -band 0xFF))
}
function Der([int]$Tag, [byte[]]$Content) { [byte[]](@([byte]$Tag) + (Get-DerLength $Content.Length) + $Content) }
function DerInt([int]$v) {
    $b = [BitConverter]::GetBytes($v); [Array]::Reverse($b)
    while ($b.Length -gt 1 -and $b[0] -eq 0 -and $b[1] -lt 0x80) { $b = $b[1..($b.Length - 1)] }
    Der 0x02 $b
}
function DerStr([string]$s) { Der 0x1B ([Text.Encoding]::ASCII.GetBytes($s)) }        # GeneralString
function DerSeq([byte[][]]$items) { Der 0x30 ([byte[]]($items | ForEach-Object { $_ })) }
function Ctx([int]$n, [byte[]]$c) { Der (0xA0 + $n) $c }
function DerPrincipal([int]$type, [string[]]$names) {
    DerSeq @((Ctx 0 (DerInt $type)), (Ctx 1 (DerSeq @($names | ForEach-Object { DerStr $_ }))))
}

# AS-REQ WITHOUT pre-authentication data, as AS-REP roasting tools send it. Returns the reply type only:
# AS-REP (TGT issued: the account does not require pre-auth) or KRB-ERROR (normal accounts).
function Send-AsReqNoPreAuth([string]$User) {
    $nonce = Get-Random -Minimum 1 -Maximum 2147483647
    $body = DerSeq @(
        (Ctx 0 (Der 0x03 ([byte[]](0x00, 0x40, 0x81, 0x00, 0x10)))),           # forwardable, renewable, canonicalize, renewable-ok
        (Ctx 1 (DerPrincipal 1 @($User))),                                      # cname (NT-PRINCIPAL)
        (Ctx 2 (DerStr $realm)),
        (Ctx 3 (DerPrincipal 2 @('krbtgt', $realm))),                           # sname (NT-SRV-INST)
        (Ctx 5 (Der 0x18 ([Text.Encoding]::ASCII.GetBytes('20370913024805Z')))),
        (Ctx 7 (DerInt $nonce)),
        (Ctx 8 (DerSeq @((DerInt 18), (DerInt 17), (DerInt 23))))               # AES256, AES128, RC4
    )
    $req = Der 0x6A (DerSeq @((Ctx 1 (DerInt 5)), (Ctx 2 (DerInt 10)), (Ctx 4 $body)))
    $len = [BitConverter]::GetBytes([int]$req.Length); [Array]::Reverse($len)
    $tcp = New-Object Net.Sockets.TcpClient($dc, 88)
    try {
        $s = $tcp.GetStream(); $s.Write([byte[]]($len + $req), 0, 4 + $req.Length)
        $buf = New-Object byte[] 8; $null = $s.Read($buf, 0, 8)
        switch ($buf[4]) { 0x6B { 'AS-REP (TGT issued without pre-auth)' } 0x7E { 'KRB-ERROR' } default { 'unknown reply' } }
    } finally { $tcp.Close() }   # reply discarded
}

# --- 1. Password spraying over Kerberos: 1 junk attempt on each of 8 accounts -> 8 x 4771 within a second. The 5th account must
#        not raise 100602, the 6th to 8th must (Wazuh handles simultaneous events in parallel, so not always the 6th)
$spray = 'amira.bensalah', 'youssef.trabelsi', 'ines.gharbi', 'mehdi.jaziri', 'salma.khelifi', 'karim.mansour', 'nour.haddad', 'rania.bouzid'
foreach ($u in $spray) { $r = Test-Bind $u 'Kerberos'; Step "Kerberos spray: $u ($r)" }
Start-Sleep 2

# --- 2. Password spraying over NTLM: 8 other accounts -> 8 x 4776, half a second apart, so that
#        the exact limit can be checked: the 6th account raises 100603, the 5th must not
$spray2 = 'leila.mejri', 'sami.dridi', 'hela.saidi', 'anis.ferchichi', 'mariem.zouari', 'walid.hamdi', 'ons.ayari', 'bilel.masmoudi'
foreach ($u in $spray2) { $r = Test-Bind $u 'Ntlm'; Step "NTLM spray: $u ($r)"; Start-Sleep -Milliseconds 500 }
Start-Sleep 2

# --- 3. AS-REP roasting: svc_scanner has pre-auth disabled -> 4768 PreAuthType 0 -> 100620
Step "AS-REQ without pre-auth for svc_scanner: $(Send-AsReqNoPreAuth 'svc_scanner')"
# Negative: same request for a normal account is refused (PREAUTH_REQUIRED), no TGT is issued
Step "AS-REQ without pre-auth for sarra.riahi (negative): $(Send-AsReqNoPreAuth 'sarra.riahi')"
Start-Sleep 2

# --- 4. Honeytoken: an authentication attempt as svc_reporting -> 4771 -> 100641
Step "honeytoken sign-in attempt as svc_reporting: $(Test-Bind 'svc_reporting' 'Kerberos')"
Start-Sleep 2

# --- 5. NewCredentials logon (runas /netonly, and how pass-the-hash tools start a process) -> 4624 type 9 -> 100651
#        The credentials are only used for outbound connections, so Windows does not check them.
Add-Type -Namespace Lab -Name Native -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
public static extern bool CreateProcessWithLogonW(string user, string domain, string password, uint logonFlags,
    string app, string cmdLine, uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
[StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
public struct STARTUPINFO { public int cb; public string r; public string d; public string t; public int x; public int y;
    public int xs; public int ys; public int xc; public int yc; public int fa; public int fl; public short sw; public short r2;
    public IntPtr r3; public IntPtr i; public IntPtr o; public IntPtr e; }
[StructLayout(LayoutKind.Sequential)]
public struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int pid; public int tid; }
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
'@
$si = New-Object Lab.Native+STARTUPINFO; $si.cb = [Runtime.InteropServices.Marshal]::SizeOf($si)
$pi = New-Object Lab.Native+PROCESS_INFORMATION
$ok = [Lab.Native]::CreateProcessWithLogonW('lab.netonly', 'FTOU7', (New-JunkPassword), 2, "$env:SystemRoot\System32\cmd.exe",
    'cmd.exe /c exit', 0x08000000, [IntPtr]::Zero, "$env:SystemRoot\System32", [ref]$si, [ref]$pi)
if ($ok) { [void][Lab.Native]::CloseHandle($pi.hProcess); [void][Lab.Native]::CloseHandle($pi.hThread); Step 'netonly process started as FTOU7\lab.netonly (cmd /c exit)' }
else { Step "netonly process start FAILED (error $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
Start-Sleep 2

# --- 6-9. Steps that need a domain identity, as SYSTEM (WS01$)
$system = @'
$ErrorActionPreference = 'Continue'
function Step($msg) { '{0} {1}' -f (Get-Date -Format HH:mm:ss), $msg }
# klist get asks the KDC for a service ticket for this logon session (TGS-REQ), as Kerberoasting tools do
function Get-ServiceTicket([string]$Spn) {
    $out = klist get $Spn 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) { 'ticket received (not exported)' } else { "request failed: $(($out -split "`n" | Where-Object { $_ -match 'error|0x' } | Select-Object -First 1))".Trim() }
}
# Negative: fresh TGT for the computer account (normal pre-authenticated logon) -> 4768 PreAuthType 2
klist purge | Out-Null
Step "negative: computer service ticket cifs/dc01 as WS01`$: $(Get-ServiceTicket 'cifs/dc01.ftou7.internal')"
Start-Sleep 2
# 6. Kerberoasting: an RC4 ticket (svc_rc4test) -> 100611. Then AES tickets: svc_sql twice (the repeat -> 100613),
#    svc_web (2nd service, must not alert) and svc_aestest (3rd service -> 100612)
Step "service ticket HTTP/legacy-app.ftou7.internal : $(Get-ServiceTicket 'HTTP/legacy-app.ftou7.internal')"
Step "service ticket svc_sql : $(Get-ServiceTicket 'MSSQLSvc/sql01.ftou7.internal:1433')"
Start-Sleep 1
klist purge | Out-Null     # without this the second request is answered from the local ticket cache
foreach ($spn in 'MSSQLSvc/sql01.ftou7.internal:1433', 'HTTP/intranet.ftou7.internal', 'HTTP/aes-app.ftou7.internal') {
    Step "service ticket $spn : $(Get-ServiceTicket $spn)"
    Start-Sleep 1
}
# 7. Honeytoken SPN (svc_reporting) -> 100640
Step "honeytoken service ticket HTTP/reports-legacy.ftou7.internal : $(Get-ServiceTicket 'HTTP/reports-legacy.ftou7.internal')"
Start-Sleep 2
# 8. Remote service creation with sc.exe against this host's own name,
#    so it succeeds without giving WS01$ admin rights anywhere else -> process creation -> 100650
& sc.exe \\WS01 create LabRemoteSvc binPath= "C:\Windows\System32\cmd.exe /c exit" start= demand | Out-Null
Step "sc.exe \\WS01 create LabRemoteSvc: exit $LASTEXITCODE"
& sc.exe \\WS01 delete LabRemoteSvc | Out-Null
Step "sc.exe \\WS01 delete LabRemoteSvc: exit $LASTEXITCODE"
# 9. Negative: the same service created locally (no \\host) -> no lateral-movement alert on the process
#    (the service installation itself still raises 100515, as in the dc_tampering suite)
& sc.exe create LabLocalSvc binPath= "C:\Windows\System32\cmd.exe /c exit" start= demand | Out-Null
Step "negative: sc.exe create LabLocalSvc (local): exit $LASTEXITCODE"
& sc.exe delete LabLocalSvc | Out-Null
'@
$dir = 'C:\LabScripts\run'
$file = Join-Path $dir 'cred-system.ps1'; $log = Join-Path $dir 'cred-system.log'
Set-Content -Path $file -Value $system -Encoding UTF8
Remove-Item $log -ErrorAction SilentlyContinue
$action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command `"& '$file' *> '$log'`""
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'LabCredTest' -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'LabCredTest'
do { Start-Sleep -Seconds 2 } while ((Get-ScheduledTask -TaskName 'LabCredTest').State -eq 'Running')
$result = (Get-ScheduledTaskInfo -TaskName 'LabCredTest').LastTaskResult
Unregister-ScheduledTask -TaskName 'LabCredTest' -Confirm:$false
Get-Content $log
Remove-Item $file, $log -Force -ErrorAction SilentlyContinue
Step "SYSTEM steps done (task result $result)"

if ((Get-Service LabRemoteSvc, LabLocalSvc -ErrorAction SilentlyContinue) -or (Get-ScheduledTask -TaskName 'LabCredTest' -ErrorAction SilentlyContinue)) {
    'WARNING leftovers found'
} else { 'cleanup verified: no test service or task left' }
