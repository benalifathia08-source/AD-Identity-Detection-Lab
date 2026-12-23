# Endpoint detection and response (EDR) on WS01

An EDR sensor on the lab workstation, six detection rules tested with harmless attack simulations, and the two response actions an analyst uses most: **kill a process tree** and **isolate a machine**. It complements the Wazuh detections in this repository: Wazuh covers identity and the domain controller, the EDR covers what happens on the endpoint and lets me act on it.

| | |
|---|---|
| **Tool** | LimaCharlie, a commercial cloud EDR, on its free tier (sensor 5.6.1), Europe region, one sensor on WS01 |
| **Rules** | 6, as code in [`rules/limacharlie-rules.yaml`](rules/limacharlie-rules.yaml), 23 unit tests passing |
| **Live tests** | **6/6 attacks detected**, one alert each; **0 alerts on 6 benign twins**; 4/4 evasion variants detected after a rule review |
| **Response** | Isolation blocked the domain controller and the internet for 79 s while the console kept working; process tree killed remotely, one process at a time and with one command |
| **Investigations** | [Script to persistence](investigations/01-script-to-persistence.md) · [Download and discovery](investigations/02-download-and-discovery.md) |

![All detections, from the first run to the retest with the corrected rules](screenshots/02-detections.png)

## Detections

| Rule | Simulation (attack) | Benign twin (must stay silent) | ATT&CK |
|---|---|---|---|
| EDR-001 | A script host (`cscript`) starts encoded PowerShell | `cscript` starts PowerShell with a readable script from Program Files | T1059.001, T1059.005 |
| EDR-002 | PowerShell writes a Run key | An installed program in Program Files writes the same Run key | T1547.001 |
| EDR-003 | Scheduled task runs a script from a Temp folder | Scheduled task runs a Windows tool | T1053.005 |
| EDR-004 | A program called `svchost.exe` runs from Temp | The real `svchost.exe` runs from System32 | T1036.005 |
| EDR-005 | `certutil`, then `curl`, downloads a script to Temp | `certutil` hashes a file, `curl` requests a text file | T1105 |
| EDR-006 | Six discovery commands from one parent within a minute | One `whoami` | T1087, T1069, T1082, T1016, T1033, T1018 |

![Unit tests of EDR-004 in the console](screenshots/06-unit-tests.png)

Full results, including the misses: [`results/detection-tests.csv`](results/detection-tests.csv).

**The first run was 5/6.** The Run key change produced no event, because the registry monitor I had just created had not reached the sensor yet. Almost five minutes after its creation, the same test was detected. A new monitor should be tested before it is trusted.

### Reviewing my own rules

Six out of six says little when the same person writes the attacks and the rules. So I reviewed the rules as an attacker would, and wrote four variants to get past them:

| Variant | First version | Corrected version |
|---|---|---|
| EDR-001: the encoded command is in quotes | No match (checked offline) | Detected |
| EDR-003: the task runs from `ProgramData` | **Missed** | Detected |
| EDR-004: the fake `svchost.exe` is in `C:\System32`, not `C:\Windows\System32` | **Missed** | Detected |
| EDR-005: `curl -O` saves to the current folder, so the command shows no suspicious path | **Missed** | Detected |

The EDR-004 gap came from one optional group in a regular expression. All six attacks and twins were run again on the corrected rules: 6/6 detected, 0 alerts on the twins. The variants stay in the test script, so a later change cannot reopen these gaps unnoticed.

## Response tests

**Isolation.** A probe on WS01 tried the domain controller (LDAP) and an internet address every 2 seconds. Both were reachable until 16:04:59 UTC, blocked from 16:05:01 to 16:06:18, and reachable again at 16:06:20 after release ([raw data](results/isolation.csv)). The sensor stayed connected to its console the whole time, which is the point: the analyst keeps access, the attacker loses it.

![WS01 isolated](screenshots/01-ws01-isolated.png)

**Killing a process tree.** I used harmless trees (`cmd > cmd > ping`) and checked on WS01 what was still running after each command ([raw data](results/kill-tests.csv)).

- **`os_kill_process` on the parent left both children running.** Killing the process named in an alert is not containment.
- **`deny_tree` ended everything in one command**, including children whose parent was already dead.
- **`deny_tree` can also reach further than expected.** It targets LimaCharlie's process identifier (the "atom"), not a process ID. In my tests, trees started close together by the same parent shared one atom, and one command ended them all. Before using it on a real machine, search for the atom and see what else carries it.

![Killing only the parent, then the whole tree](screenshots/03-kill-process-tree.png)

*`deny_tree` sends no reply, so the console keeps waiting. The result was checked on WS01.*

## What each source saw

Defender, Sysmon (which Wazuh collects in this lab) and the EDR all run on WS01. For the same attack run:

| Step | EDR | Sysmon | Defender |
|---|---|---|---|
| Encoded PowerShell, scheduled task, fake `svchost.exe`, `curl` | Process events | Process events | Not blocked |
| Run key | Key and process, **not the value** | **The full value** (event 13) | Not blocked |
| `certutil` download | Nothing | Nothing | **Blocked** (event 1117) |
| `nltest` | Process and network connection | Network connection only | Not blocked |

No source had everything. This compares the events recorded on WS01, not Wazuh alerts: the Wazuh server was off during these tests, because the host does not have enough memory for all the machines at once.

## Decisions, and why

- **LimaCharlie.** It is free for two endpoints without a payment card, shows raw telemetry, and lets me write and version my own rules. The concepts (process tree, isolation, response console) carry over to commercial EDRs, although the interface and query language differ.
- **Workstation only.** The sensor is not on the domain controller or on my own computer: telemetry goes to a cloud service, so it only covers a machine with no personal data.
- **Microsoft Defender stayed on, with no exclusions.** It blocked `certutil` every time. I kept that as a result instead of working around it, and tested the rule with `curl`, the tool an attacker might try next. The `certutil` part of EDR-005 is covered by unit tests only.
- **EDR-002 looks at who writes the Run key, not at what is written.** The integrity-monitoring event it uses gave the key and the process, but not the value. LimaCharlie also documents a `REGISTRY_WRITE` event with the first 16 bytes of the value, which I have not tested. The rule alerts on script tools and on programs running from user-writable folders.
- **EDR-004 looks at name and folder, not at the signature.** The fake `svchost.exe` is a renamed Microsoft tool, so its signature is valid. A "signed means safe" check would miss it.
- **EDR-006 needs four commands within 60 seconds.** Administrators run one or two of these all day; a burst from one parent is what stands out.
- **Report first, no automatic isolation.** Isolating a machine on a false positive interrupts someone's work, so a person decides.
- **Every rule has a benign twin**, the same principle as the Wazuh rules in this repository.

## Limits

- One workstation, simulated behaviour, and a few test runs on one day. This shows that the rules work here, not their false-positive rate in a company.
- **EDR-002 would be noisy in a company.** Normal programs that install in AppData and start at sign-in, such as OneDrive or Discord, match it. It needs a baseline and exceptions first. It also alerts on administrators who set Run keys with a script, and misses a malicious program that runs from Program Files.
- EDR-003 only sees tasks created with `schtasks.exe`, not through PowerShell or the Windows API. A task imported from an XML file is seen only if the file's path is suspicious.
- EDR-004 knows a fixed list of Windows process names and expects Windows on `C:`. EDR-005 covers three tools, and a renamed copy of one of them would pass.
- EDR-006 has no unit test, only live tests.
- I wrote the attacks myself. An independent set, such as Atomic Red Team, would be a stronger test and is the next step.
- Detections took roughly two minutes to appear on the console page and in search, although the platform reports about 0.1 to 1.2 s of event latency.

## Reproduce it

1. Create a LimaCharlie organization (sensor quota 2, no payment method) and an installation key.
2. Take a snapshot of the VM. Download the 64-bit Windows sensor from the console's *Install Sensors* page, save it on the VM as `C:\LabScripts\edr\rphcp.exe`, and copy the scripts to the same folder. In an elevated PowerShell, run [`scripts/Install-EdrSensor.ps1`](scripts/Install-EdrSensor.ps1): it checks the publisher's signature and asks for the key without displaying it. Delete the key in the console afterwards.
3. Under *File & Registry Integrity*, add a rule with these two patterns, then wait about five minutes:
   `\\REGISTRY\\USER\\S-*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run*` and `\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run*`
4. Under *Infrastructure > Apply New Config*, apply [`rules/limacharlie-rules.yaml`](rules/limacharlie-rules.yaml).
5. On WS01, in an elevated PowerShell, run `Invoke-EdrSimulations.ps1 -Set Attack`, then `-Set Evasion`, `-Clean`, `-Set Benign` and `-Clean` again.
6. Response: `Measure-Isolation.ps1 -Start` before isolating, and `Start-KillTestTree.ps1` for the kill test. The atom for `deny_tree` is in the process event on the sensor's *Timeline* page.

All four scripts refuse to run on any computer other than WS01, and the simulations contain no malicious code: the "payload" writes one line to a text file.
