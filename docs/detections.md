# Detections

Custom Wazuh rules live in [`rules/ad_identity_rules.xml`](../rules/ad_identity_rules.xml) (ID range 100500–100599) and [`rules/ad_credential_rules.xml`](../rules/ad_credential_rules.xml) (credential access and lateral movement, 100600–100699). They are deployed with `scripts/host/Deploy-WazuhConfig.ps1`, which validates the ruleset before restarting the manager.

Endpoint detections written for the EDR sensor on WS01 are documented separately in [`edr/README.md`](../edr/README.md).

## Summary

| Suite | Rules | Live tests | Last run |
|---|---|---|---|
| Privileged group membership changes | 100500–100505 | 10/10 | 2026-12-24 |
| DC and logging tampering | 100510–100516 | 8/8 | 2026-12-24 |
| Privileged account lifecycle | 100520–100525 | 9/9 | 2026-12-24 |
| False-positive tuning | 100530–100535 | 11/11 (+1 control) | 2026-12-24 |
| Credential access and lateral movement | 100600–100651 | 27/27 | 2026-12-24 |

Run any suite end to end from the host: `scripts/host/Invoke-DetectionTests.ps1 -Suite <privileged_groups|dc_tampering|account_changes|fp_tuning|credential_access>`. It runs the suite's test script(s) on the VMs, then `scripts/wazuh/check_test_alerts.py` compares the alerts with `tests/<suite>.expect.json`. Every test change is reverted by the test script itself.

### How tests are built

`wazuh-logtest` cannot decode Windows Event Channel events (an internal decoder only applies to agent traffic), so every rule is tested **live**: a script performs the real, harmless action on a lab VM and the checker verifies which rule and level Wazuh produced. Each suite includes **negative tests** that confirm ordinary activity stays at the default level.

## Privileged group membership changes — MITRE ATT&CK T1098 (Account Manipulation)

**Why it matters:** adding an account to a group such as Domain Admins or Backup Operators is one of the most direct ways to gain lasting control of a domain, and one of the most common steps after an account is compromised.

**What Wazuh already does:** the default ruleset alerts on about 40 well-known groups (rules 60154–60193), e.g. 60159 Domain Admins (level 12). Those alerts are titled "... Group Changed" for both additions and removals, and name neither the member nor the person who made the change.

**What the custom rules add:**

| Rule | Level | Fires when | Built on |
|---|---|---|---|
| 100500 | 12 | Member **added** to a tier-0 / high-impact group, with member and actor in the title | 60154, 60159, 60164, 60166, 60167, 60168, 60173–60176 |
| 100502 | 8 | Member **removed** from one of those groups | same |
| 100501 | 12 | Member added to **DnsAdmins** (no well-known SID, no default rule) | 60144 |
| 100503 | 8 | Member removed from DnsAdmins | 60145 |
| 100505 | 14 | A privileged group was changed by an account **outside the approved admins** (FTOU7\Administrator, FTOU7\adm.amira), matched **by SID** | 100500, 100501 |

Groups are matched by SID wherever possible, so the rules keep working on non-English systems and after a group is renamed.

### Testing

`wazuh-logtest` cannot decode Windows Event Channel events (they use an internal decoder that only applies to events arriving from agents), so the rules are tested **live**:

1. `scripts/windows/Invoke-PrivGroupTests.ps1` on DC01 makes 10 real membership changes and reverts each within seconds. The last two run as SYSTEM, so they are logged under the DC's machine account `DC01$`.
2. `scripts/wazuh/check_test_alerts.py` on the Wazuh server matches each change to the alert it produced.

**Result 2026-10-06: 10/10 passed.**

| # | Change | Actor | Expected | Result |
|---|---|---|---|---|
| 1 | omar.chaabane → Backup Operators (add) | Administrator | 100500 / 12 | PASS |
| 2 | omar.chaabane → Backup Operators (remove) | Administrator | 100502 / 8 | PASS |
| 3 | sami.dridi → Domain Admins (add) | Administrator | 100500 / 12 | PASS |
| 4 | sami.dridi → Domain Admins (remove) | Administrator | 100502 / 8 | PASS |
| 5 | omar.chaabane → DnsAdmins (add) | Administrator | 100501 / 12 | PASS |
| 6 | omar.chaabane → DnsAdmins (remove) | Administrator | 100503 / 8 | PASS |
| 7 | omar.chaabane → GG-Sales (add) — negative test | Administrator | 60141 / 5 (default) | PASS |
| 8 | omar.chaabane → GG-Sales (remove) — negative test | Administrator | 60142 / 5 (default) | PASS |
| 9 | omar.chaabane → Backup Operators (add) | DC01$ (SYSTEM) | 100505 / 14 | PASS |
| 10 | omar.chaabane → Backup Operators (remove) | DC01$ (SYSTEM) | 100502 / 8 | PASS |

Raw sample events from the first round of tests are kept in `tests/events/privileged_groups/` (exported with `scripts/wazuh/export_events.py`) for reuse in a detection-as-code pipeline.

### Tuning notes

- The approved-admin list is inline in rule 100505 and matches **SIDs**, not names (changed 2026-10-08). Names can be renamed, and every machine has a local account called "Administrator", which a name-based allowlist would have trusted. With more admins, move the SIDs to a Wazuh CDB list.
- If local Administrators membership is ever managed by GPO (Restricted Groups), those changes are made by the computer account and would trigger 100505. Add the expected machine accounts to the allowlist in that case.

## DC and logging tampering — T1562.002, T1070.001, T1543.003, T1053.005

**Why it matters:** attackers who reach a domain controller often turn auditing off, clear logs, or add a service or scheduled task to keep their access. The defaults alert on most of these at low levels (4–9) and never consider *where* it happened.

| Rule | Level | Fires when | Built on |
|---|---|---|---|
| 100510 | 12 | Audit policy changed on a DC by a **user** account (4719) | 60112 (8) |
| 100512 | 13 | Security log cleared on any host (1102) | 60117 / 63103 |
| 100513 | 10 | Any other event log cleared (104), names the log | 63104 (5) |
| 100514 | 12 | Service installed on a DC (4697, names the installer) | 60103 (no default) |
| 100515 | 6 | Service installed on another host (4697) | 60103 (no default) |
| 100516 | 12 | Scheduled task created on a DC (4698) | 60228 (4) |

DCs are recognised by hostname (`DC<n>.`). With more DCs or a different naming scheme, use a CDB list.

**Tuning decision:** Group Policy applying audit settings also logs 4719, under the computer account (`DC01$`). Those events keep the default level 8 rather than being suppressed: an attacker running as SYSTEM produces exactly the same event, so silencing it would create a blind spot.

**Test results 2026-10-07: 8/8 passed** (`scripts/windows/Invoke-TamperTests-DC.ps1`, `Invoke-TamperTests-WS.ps1`). Logs are only cleared on WS01, after a backup to `C:\LabBackups\` (`wevtutil cl <log> /bu:<file>`), and their events were already in Wazuh.

| Test | Expected | Result |
|---|---|---|
| Audit policy changed on DC01 by Administrator | 100510 / 12 | PASS |
| Same change as SYSTEM (`DC01$`) | 60112 / 8 (default kept) | PASS |
| Service installed on DC01 | 100514 / 12 | PASS |
| Scheduled task created on DC01 | 100516 / 12 | PASS |
| Security log cleared on WS01 | 100512 / 13 | PASS |
| Windows PowerShell log cleared on WS01 | 100513 / 10 | PASS |
| Service installed on WS01 | 100515 / 6 | PASS |
| Negative: scheduled task on WS01 | 60228 / 4 (default) | PASS |

Lessons from building this suite: the log-clearing events keep their details under `win.logFileCleared.*`, and task names are stored with a doubled backslash (`\\LabTestTask`). `scripts/wazuh/show_events.py` prints the exact decoded field names of any event, which avoids guessing.

## Privileged account lifecycle — T1136.002, T1098

**Why it matters:** creating a new admin account, re-enabling a dormant one, or resetting an admin's password are quiet ways to gain or keep privileged access.

Admin accounts in this lab: objects in `OU=Admins,OU=FTOU7`, names starting `adm.`, and the built-in Administrator (RID 500).

| Rule | Level | Fires when | Built on |
|---|---|---|---|
| 100520 | 10 | Account object created in the Admins OU (5137) | 60230 (4) |
| 100521 | 10 | Admin-named account created (4720) | 60109 (8) |
| 100522 | 12 | Admin-named account enabled or re-enabled (4722) | 60109 (8) |
| 100524 | 12 | Built-in Administrator (RID 500) enabled (4722) | 60109 (8) |
| 100523 | 10 | Password of an admin-named account reset (4724) | 60103 (no default) |
| 100525 | 10 | Password of the built-in Administrator reset (4724) | 60103 (no default) |

**Telemetry gap found and fixed:** DC01 logged attribute changes (5136) but never object creation (5137) in the lab OUs, because the default AD audit settings (SACLs) do not audit "create child" there. `scripts/windows/Set-LabDirectorySACL.ps1` adds an audit entry on `OU=FTOU7` (Everyone, Success, CreateChild + DeleteChild, inherited by all child OUs), which also makes object deletion (5141) visible.

**Test results 2026-10-07: 9/9 passed** (`scripts/windows/Invoke-AccountTests.ps1`, using a temporary `adm.testops` admin account and a `test.user` negative case, both deleted at the end).

| Test | Expected | Result |
|---|---|---|
| adm.testops object created in Admins OU (5137) | 100520 / 10 | PASS |
| adm.testops created (4720) | 100521 / 10 | PASS |
| adm.testops enabled / re-enabled (4722) | 100522 / 12 | PASS |
| adm.testops password reset (4724) | 100523 / 10 | PASS |
| adm.testops disabled (4725) | 60111 / 8 (default) | PASS |
| Negative: test.user object created (5137) | 60230 / 4 | PASS |
| Negative: test.user created (4720) | 60109 / 8 | PASS |
| Negative: test.user enabled (4722) | 60109 / 8 | PASS |
| Negative: test.user password set (4724) | no custom alert | PASS |

**Not live-tested on purpose:** 100524 and 100525 (built-in Administrator enabled or reset). Testing them would mean disabling and changing the domain's real Administrator account.

**Expected noise:** creating an enabled admin account produces 5137 + 4720 + 4724 (initial password) + 4722, so a single creation raises four alerts. A future improvement is to group them in the dashboard by `subjectLogonId`.

## False-positive tuning — 100530–100535

Once the lab behaved like a real environment (an interactive admin sign-in, Windows Update, LAPS), several rules fired on legitimate Windows activity. Over about two hours: 100514 ×18, 100516 ×11, 100525 ×1, plus the default Sysmon rules 92213 ×6 (level 15) and 92057 ×3 (level 12) on WS01.

**Principle: nothing is silenced.** No rule is set to level 0. Benign patterns are re-ranked to a low level under their own rule ID (still searchable), and every exclusion needs several fields to match at once. Fields were read from real alerts first (`scripts/wazuh/show_alert_fields.py`). Note: decoded Windows field values contain doubled backslashes, hence `\\+` in the path patterns.

| Rule | Level | Benign pattern | All of these must match |
|---|---|---|---|
| 100530 | 3 | Per-user service instances created at every interactive sign-in (`CDPUserSvc_25fab5`, …) | service type `0xd0`/`0xe0` (user service + instance bits), created by SYSTEM, name ends in `_<hex>` |
| 100531 | 3 | Microsoft Defender platform updates | created by SYSTEM, binary in `ProgramData\Microsoft\Windows Defender\Platform\<version>\` or `system32\drivers\wd\` |
| 100532 | **8** | Windows servicing tasks after updates | created by SYSTEM, task under `\Microsoft\Windows\`. **Lowered to medium only:** attackers also hide tasks there |
| 100533 | 3 | Explorer's task at an admin's interactive sign-in | task name exactly `\CreateExplorerShellUnelevatedTask` **and** action `C:\Windows\Explorer.EXE /NoUACCheck` (added 2026-10-08, so the name cannot be reused to hide another payload) |
| 100534 | 3 | Windows LAPS rotating the local Administrator password | reset by SYSTEM, on a non-DC host |
| 100535 | 3 | PowerShell's own execution-policy test file at every start | image `powershell.exe`/`pwsh.exe`, file `AppData\Local\Temp\__PSScriptPolicyTest_<8>.<3>.ps1` |

**Fixed the tool, not the rule:** rule 92057 ("PowerShell executed a base64 encoded command") fired on every call of the lab's SSH helper, which used `-EncodedCommand`. That is attacker tradecraft, so the rule stays untouched. `scripts/host/Invoke-LabCommand.ps1` now copies a script file to `C:\LabScripts\run\`, runs it in the existing SSH PowerShell session and deletes it. To allow local scripts, the "LAB - Security Baseline" GPO sets the execution policy to **RemoteSigned** (local scripts run, downloaded scripts must be signed).

**Test results 2026-10-07: 10/10 passed** (`Invoke-TuningTests-DC.ps1`, `Invoke-TuningTests-WS.ps1`). Each downgrade has a negative twin proving the suspicious variant still alerts at full severity:

| Test | Expected | Result |
|---|---|---|
| T1 Defender-path service created by SYSTEM | 100531 / 3 | PASS |
| T2 same path, created by Administrator | 100514 / 12 (still alerts) | PASS |
| T3 per-user service *template* (type 0x50) by Administrator | 100514 / 12 (still alerts) | PASS |
| T4 task `\Microsoft\Windows\LabTuneSys` by SYSTEM | 100532 / 8 | PASS |
| T5 task `\Microsoft\Windows\LabTuneAdm` by Administrator | 100516 / 12 (still alerts) | PASS |
| T6 `\CreateExplorerShellUnelevatedTask` running `Explorer.EXE /NoUACCheck` | 100533 / 3 | PASS |
| T6b same task name with a `cmd.exe` payload | 100516 / 12 (still alerts) | PASS |
| T8 `Reset-LapsPassword` (rotation by SYSTEM) | 100534 / 3 | PASS |
| T9 PowerShell start (policy-test file) | 100535 / 3 | PASS |
| T10 other `.ps1` dropped in Temp | 92213 / 15 (still alerts) | PASS |
| T11 deliberate harmless `-EncodedCommand` | 92057 / 12 (rule intact) | PASS |

**T7 control: Windows LAPS blocks manual resets.** Trying to set the LAPS-managed local Administrator password by hand (as a local admin) is refused with `STATUS_POLICY_CONTROLLED_ACCOUNT` (0xC000A08B, "The account is controlled by external policy and cannot be modified"). So the negative case for 100534 cannot occur on a LAPS-managed account; the test asserts the refusal instead.

**100530 verified with a real sign-in (2026-10-08):** An interactive DC01 console sign-in created 14 per-user service instances (`CDPUserSvc_100fcea`, `WpnUserService_100fcea`, …). All 14 landed at **level 3** (100530) instead of 12. The same sign-in produced the real `\CreateExplorerShellUnelevatedTask`, which matched the stricter 100533 (name + `Explorer.EXE /NoUACCheck`).

**Expected medium-level noise:** after reboots and updates, Windows re-registers servicing tasks on DC01 (`UpdateOrchestrator\MusUx_UpdateInterval`, `Defrag\ScheduledDefrag`, `Windows Defender Scheduled Scan`), which arrive as 100532 (level 8) by design.

**Regression:** all other suites re-run with the tuning rules loaded: 27/27 still pass (37/37 in total).
## Credential access and lateral movement — T1110.003, T1558.003, T1558.004, T1003.006, T1550.002, T1021.002

**Why it matters:** after the first foothold, attackers go after credentials (passwords, Kerberos tickets, the domain's password hashes) and reuse them to move to other machines. These are the steps between "one compromised workstation" and "domain admin".

**What Wazuh already does:** almost nothing specific. Pre-authentication failures (4771), NTLM failures (4776), TGT requests (4768) and directory access (4662) only reach the generic audit success/failure rules (60103 at level 0, 60104 at level 5). Service tickets (4769) arrive as "Windows Logon Success" (60106) and, for IPv4 clients, are then ignored (92651, level 0). The only built-in burst rule, 60205 "Multiple Windows audit failure events", counts failures of any kind and says nothing about the technique or the source.

The default rule each event reaches first was read from real lab events (`scripts/wazuh/show_events.py`) before any rule was written, and every rule extends that rule, as in the other suites.

| Rule | Level | Fires when | Built on |
|---|---|---|---|
| 100600 | 5 | Kerberos pre-authentication failed with a bad password (4771, 0x18), named with the source IP | 60104, 60205 |
| 100601 | 5 | NTLM validation failed (4776, bad password or unknown user), named with the source workstation | 60104, 60205 |
| 100602 | 12 | **Password spraying (Kerberos):** failures for 6 or more **different** accounts from one IP within 2 minutes | 100600, `frequency="6"` |
| 100603 | 12 | **Password spraying (NTLM):** the same, per source workstation | 100601, `frequency="6"` |
| 100604 | 5 | The same account fails again over Kerberos from the same IP within 2 minutes. Keeps repeats out of the 100602 count | 100600, `frequency="2"` |
| 100605 | 5 | The same for NTLM. Keeps repeats out of the 100603 count | 100601, `frequency="2"` |
| 100610 | 3 | Service ticket for a **user-account** service (not a computer account, not krbtgt): the only tickets worth Kerberoasting | 60106, 92651 |
| 100611 | 12 | **Kerberoasting:** RC4-encrypted service ticket (0x17 / 0x18) for a user account | 100610 |
| 100612 | 12 | **Kerberoasting:** tickets for 3 or more different user-account services from one source within 60 s (works even when every ticket is AES) | 100610, `frequency="3"` |
| 100613 | 3 | The same service is requested again from the same source within 60 s. Keeps repeats out of the 100612 count | 100610, `frequency="2"` |
| 100620 | 12 | **AS-REP roasting:** TGT issued without pre-authentication (4768, PreAuthType 0) | 60103 |
| 100630 | 12 | **DCSync:** "Replicating Directory Changes" (or the filtered-set variant) used by an account that is not a DC (4662) | 60103 |
| 100631 | 14 | **DCSync:** "Replicating Directory Changes **All**" (the right that returns password hashes) used by a non-DC account | 60103 |
| 100640 | 15 | **Honeytoken:** service ticket requested for `svc_reporting` | 100610 |
| 100641 | 15 | **Honeytoken:** authentication attempt as `svc_reporting` | 100600, 100601 |
| 100650 | 12 | **Remote service creation:** `sc.exe \\<host> create|config` seen on the source machine. PsExec and similar tools never start `sc.exe`, so they are not seen here | 61603 (Sysmon 1) |
| 100651 | 10 | **Pass-the-hash pattern:** NewCredentials logon (4624 type 9 through `seclogo`): `runas /netonly`, and how pass-the-hash tools start a process with a stolen hash | 67022, 60106 |

**Design notes**

- **Spraying vs. a user mistyping:** both rules require *different* account names from the *same* source (`same_field` + `different_field`), so a user failing several times on their own account never escalates.
- **Honeytoken first:** `svc_reporting` has an SPN but no service uses it, so any ticket or sign-in attempt for it is an attack by definition. Its rules are checked before the RC4, burst and spraying rules, so a honeytoken hit keeps its own level-15 alert even inside a spray or a Kerberoasting burst.
- **How Wazuh counts, corrected 2026-12-24:** a frequency rule fires on the Nth match, the current event included (`rules.c` stores N − 2, and `Search_LastSids` in `eventinfo.c` then needs N − 1 earlier matches). An earlier version of this page said N + 1. Also, `different_field` compares each earlier event only with the **current** one, not with each other. So the old spraying rule alerted at 5 accounts instead of 6, and also when one user failed four times and a second user once. Rules 100604, 100605 and 100613 now take the repeats, so only the first failure per account (or ticket per service) is counted.
- **RC4 and honeytoken tickets are not part of the burst count.** They raise their own alert on the first ticket (100611, 100640), so 100612 needs three *other* services.
- **Known gap:** if an account's first failure is older than the time window while a repeat is still inside it, that account is not counted. A slow, repeating spray can stay below the limit.
- **DCSync allowlist:** the domain controller is excluded by SID (`S-1-5-18`, Local System on the DC), as recorded in the lab's own 4662 events. Names are not used, because an attacker can choose one. A larger domain must add the SIDs of its other DCs and of directory-sync servers (e.g. Entra Connect).
- **Remote service creation is detected on the source,** where the command line names the target. On the target, a service installed remotely looks like any other 4697/7045 (100514/100515 still raise it, and the default 92650 catches binaries dropped in `%SystemRoot%`).

**How the attacks are reproduced without real credentials** (`scripts/windows/Invoke-CredentialTests-DC.ps1`, `Invoke-CredentialTests-WS.ps1`, `Invoke-CredentialTests-DCCleanup.ps1`):

- Every "password" is 32 random characters generated by the test script, never displayed and valid for nothing, so every sign-in attempt fails by design. The domain has no lockout threshold, and no account gets more than 10 attempts.
- **Spraying:** one failed LDAP bind per account, forcing Kerberos (→ 4771) or NTLM (→ 4776), from WS01.
- **Kerberoasting:** `klist get <SPN>` as SYSTEM on WS01 (the computer account `WS01$`), the same TGS request a Kerberoasting tool makes. The lab's real SPN accounts are AES-only since the hardening, so the suite creates a temporary RC4-only account, `svc_rc4test`, to reproduce a legacy service account, and an AES-only one, `svc_aestest`, as the third service of the burst. Both are deleted at the end. Tickets stay in memory and are never exported.
- **AS-REP roasting:** a raw Kerberos AS-REQ without pre-authentication data, built byte by byte in PowerShell and sent to port 88, exactly as roasting tools do. The reply is discarded.
- **DCSync:** the LDAP DirSync control, which makes the DC check the same replication rights a DCSync tool uses. It asks for the temporary account's password attributes, so the DC also checks "Get-Changes-All" (two 4662 events, as with a real DCSync). Only the attribute names are counted; values are discarded, and the account is deleted by the cleanup step.
- **Pass-the-hash pattern:** `CreateProcessWithLogonW` with `LOGON_NETCREDENTIALS_ONLY` and a made-up account, the API behind `runas /netonly` and pass-the-hash tools. Windows does not check these credentials, so nothing is authenticated.
- **Remote service creation:** `sc.exe \\WS01 create` as SYSTEM, against the workstation's own name, so the remote service-control path is used without giving `WS01$` admin rights anywhere else. The service runs `cmd.exe /c exit` and is deleted immediately.

**Counting check, 2026-12-24.** The old and new versions of these rules were replayed through the real Wazuh 4.14 rule engine (`wazuh-logtest`), with events recorded in the lab and only the account or service name changed. The entry condition was adapted, because logtest has no Windows decoder; the counting part is unchanged.

| Events from one source | Old rules | New rules |
|---|---|---|
| 8 different accounts | alert at the 5th | alert at the **6th** |
| One account four times, then a second account | **false alert** | no alert |
| 5 accounts, twice each | alert | no alert (5 accounts) |
| 5 accounts, twice each, then a 6th | alert at the 5th event | alert at the 6th account |
| Tickets for 2 services | **false alert** | no alert |
| Tickets for 3 AES services | alert at the 2nd | alert at the **3rd** |
| One service three times, then a second | **false alert** | no alert |

**Test results 2026-12-24: 27/27 passed** (15 of them check that something does *not* alert). The first run of this version was 26/27: in the Kerberos spray, eight failures within a second, the alert came at the 7th account instead of the 6th. Wazuh matches rules in parallel (two threads on this server), and the 5th and 6th failure arrived in the same millisecond. The rule was not changed. The Kerberos test now accepts the alert at the 6th to 8th account, and the NTLM test sends its attempts half a second apart to check the exact limit.

| Test | Expected | Result |
|---|---|---|
| Kerberos pre-auth failure named (4771) | 100600 / 5 | PASS |
| Kerberos spray: 5th account does not alert yet (4771) | 100600 / 5, **not** 100602 | PASS |
| Kerberos spray in one second: alert by the 6th to 8th (4771) | 100602 / 12 | PASS |
| NTLM validation failure named (4776) | 100601 / 5 | PASS |
| NTLM spray: 5th account does not alert yet (4776) | 100601 / 5, **not** 100603 | PASS |
| NTLM spray: 6th account raises the alert (4776) | 100603 / 12 | PASS |
| Repeats by one account are grouped, Kerberos (4771) | 100604 / 5, **not** 100602 | PASS |
| Negative: 5 repeats + a 2nd account, Kerberos (4771) | 100600 / 5, **not** 100602 | PASS |
| Repeats by one account are grouped, NTLM (4776) | 100605 / 5, **not** 100603 | PASS |
| Negative: 5 repeats + a 2nd account, NTLM (4776) | 100601 / 5, **not** 100603 | PASS |
| Honeytoken svc_reporting sign-in attempt (4771) | 100641 / 15 | PASS |
| AS-REP roasting: TGT without pre-auth (4768) | 100620 / 12 | PASS |
| Negative: pre-authenticated TGT for WS01$ (4768) | no custom alert (event present) | PASS |
| Kerberoasting: RC4 ticket for svc_rc4test (4769) | 100611 / 12 | PASS |
| Repeated ticket for the same service is grouped (4769) | 100613 / 3, **not** 100612 | PASS |
| Negative: 2nd service does not raise the burst (4769) | 100610 / 3, **not** 100612 | PASS |
| Kerberoasting burst: 3rd service raises it, all AES (4769) | 100612 / 12, **not** 100611 | PASS |
| Negative: AES ticket for svc_sql is not RC4 (4769) | 100610 / 3, **not** 100611 | PASS |
| Negative: computer service ticket cifs/DC01 (4769) | no custom alert (event present) | PASS |
| Honeytoken svc_reporting service ticket (4769) | 100640 / 15 | PASS |
| DCSync: Get-Changes by Administrator (4662) | 100630 / 12 | PASS |
| DCSync: Get-Changes-All by Administrator (4662) | 100631 / 14 | PASS |
| Negative: replication request by DC01$ (4662) | no custom alert (event present) | PASS |
| Remote service creation with sc.exe \\WS01 (Sysmon 1) | 100650 / 12 | PASS |
| Negative: local sc.exe create (Sysmon 1) | no custom alert (event present) | PASS |
| Pass-the-hash pattern: NewCredentials logon (4624) | 100651 / 10 | PASS |
| Negative: SSH network logon, type 3 (4624) | 60106 / 3 | PASS |

**Checker improvement:** many of these events raise no alert at all by default, so "no custom alert" could also mean "the event never reached Wazuh". Negative tests can now set `"require_event": true`, which also requires the event in Wazuh's archive (`archives.json`), and `"forbid"`, which fails if a given rule fired (e.g. the spraying rule on a single account's failures).

**Known limits:** the SACL on the domain root audits replication rights for Administrators and Domain Users only, so DCSync by an account outside Domain Users (e.g. a computer account) would not be logged. Spraying over other protocols (e.g. SMB with 4625 on a member server) and Kerberos spraying of non-existent accounts (4768 failure 0x6) are not covered yet.
