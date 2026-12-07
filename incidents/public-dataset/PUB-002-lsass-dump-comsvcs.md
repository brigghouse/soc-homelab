# PUB-002: LSASS dumped with rundll32 and comsvcs.dll on WORKSTATION5

**Evidence class: public dataset.** OTRF recording `psh_lsass_memory_dump_comsvcs` (MIT), pinned in [`manifest.json`](../../detections/public-replay/manifest.json). This is the recording that showed my LSASS rule was blind to this technique; see [docs/07-public-replay.md](../../docs/07-public-replay.md).

| Field | Value |
|---|---|
| Case ID | PUB-002 |
| First seen / last seen | 2020-10-18 23:50:05.910Z / 23:50:05.994Z |
| Priority | P1 |
| Severity | High: cached credentials of everyone logged on to WORKSTATION5 are exposed |
| Disposition | **True positive** |
| Host / account | WORKSTATION5 / WORKSTATION5\wardog |
| MITRE ATT&CK | T1003.001 LSASS Memory; T1218.011 Rundll32 |
| Rule | [`proc_access_win_lsass_memory_read`](../../detections/sigma/proc_access_win_lsass_memory_read.yml) (after commit `77536b7`): 2 matches |

## 1. Summary
PowerShell started `rundll32.exe` to call the `MiniDump` export of `comsvcs.dll` against process ID 756 (LSASS). The full memory dump was written to the user's Temp folder. This is a living-off-the-land credential dump: no attacker binary, only Windows files.

## 2. Detection
Sysmon 10: `rundll32.exe` opened `lsass.exe` with `0x1410`, then `0x1fffff`. Before commit `77536b7` the rule ignored every source process in System32 and missed this; the replay exposed it.

## 3. Investigation

### Timeline (UTC)
| Time | Source | What happened |
|---|---|---|
| 23:50:05.910 | Sysmon 1 | `rundll32.exe C:\windows\System32\comsvcs.dll MiniDump 756 C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp full`, parent `powershell.exe` (PID 6100), user wardog |
| 23:50:05.963 | Sysmon 10 | rundll32 (PID 4824) opens LSASS with `0x1410` (query + read memory) |
| 23:50:05.963 | Sysmon 11 | File created: `…\Temp\lsass-comsvcs.dmp` |
| 23:50:05.994 | Sysmon 10 | rundll32 opens LSASS with `0x1fffff` (all access) |

### Evidence
- **For:** the command line names the technique outright (`comsvcs.dll MiniDump <LSASS PID> … full`). The parent is an interactive PowerShell, not a crash-reporting service. A `.dmp` file appears in a user-writable folder within 60 ms.
- **Against:** Windows Error Reporting (`WerFault.exe`) can legitimately dump LSASS after a crash. It is not involved here, and there is no crash event.
- **Missing:** no 4104 script block for the PowerShell session, so I can't see whether the dump was exfiltrated. The recording is short (184 events) and has no Sysmon 3 network events at all, so the absence of exfiltration is unknown, not disproved.

### Analysis
Command line, access rights and the dump file together leave no benign reading. True positive.

## 4. Containment and remediation
**Performed:** none (public recording).

**Recommended:**
1. Isolate WORKSTATION5.
2. Collect the dump file's hash, then delete it.
3. Reset passwords for every account with a session on the host since the last reboot, starting with privileged ones.
4. Turn on LSA protection (RunAsPPL) and Credential Guard where supported.
5. Add an ASR rule to block credential stealing from LSASS.

## 5. Lessons learned
- A directory-wide allowlist (`C:\Windows\System32\*`) is too broad for LSASS access: LOLBins live there. Fixed by naming the trusted processes.
- A cheap second detection would be Sysmon 1 with `comsvcs.dll` and `MiniDump` in the command line; it fires even where Sysmon 10 is not collected.

## 6. Handover
- **Status:** escalated (P1). Next: confirm isolation and whether the dump left the host (proxy and EDR network logs).
