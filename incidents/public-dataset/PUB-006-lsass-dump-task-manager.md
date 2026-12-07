# PUB-006: LSASS dump created from Task Manager in an interactive session

**Evidence class: public dataset.** OTRF recording `rdp_interactive_taskmanager_lsass_dump` (MIT, 5,489 events), pinned in [`manifest.json`](../../detections/public-replay/manifest.json).

| Field | Value |
|---|---|
| Case ID | PUB-006 |
| First seen / last seen | 2020-09-22 08:38:11Z / 08:38:27Z |
| Priority / severity | P1 / High |
| Disposition | **True positive.** Needs confirmation with the user, because a support engineer can do this legitimately |
| Account | THESHIRE\pgustavo |
| MITRE ATT&CK | T1003.001 LSASS Memory |
| Rule | [`proc_access_win_lsass_memory_read`](../../detections/sigma/proc_access_win_lsass_memory_read.yml) (after commit `77536b7`): 3 matches out of 1,962 process-access events |

## 1. Summary
pgustavo opened Task Manager from Explorer and used "Create dump file" on `lsass.exe`. The dump was written to `C:\Users\pgustavo\AppData\Local\Temp\lsass.DMP`. It needs nothing but a GUI and admin rights, and it gives the same result as Mimikatz offline.

## 2. Detection
Sysmon 10 from `taskmgr.exe` to `lsass.exe` with `0x1410`, then `0x1fffff`. Before the fix, Task Manager's System32 path put it in the allowlist.

## 3. Investigation

### Timeline (UTC)
| Time | Source | What happened |
|---|---|---|
| 08:38:11.329 | Sysmon 1 | `taskmgr.exe /4`, parent `explorer.exe`, user pgustavo (opened from the desktop) |
| 08:38:1x | Sysmon 10 | Task Manager queries LSASS (`0x1000`, `0x1400`): normal when listing processes; **not** matched |
| 08:38:1x | Sysmon 10 | `0x1410` and `0x1fffff`: reading memory; **matched** |
| 08:38:27.371 | Sysmon 11 | `taskmgr.exe` creates `…\AppData\Local\Temp\lsass.DMP` |

### Near misses inside the same recording
Of 1,962 routed Sysmon 10 events, most are `svchost.exe` opening LSASS with `0x1000` or `0x3000`, and Task Manager listing processes with `0x1000`. None match, because those masks only query, they don't read memory. This is the kind of everyday noise a looser rule would bury analysts in.

### Evidence
- **For:** a full-access handle followed by a `.DMP` file named after LSASS in a user Temp folder.
- **Against:** Microsoft support sometimes asks for an LSASS dump to debug authentication problems. That leaves a ticket.
- **Missing:** the dataset name says the session was over RDP, but this recording has no type-10 logon (4624) I could find. I can't confirm where pgustavo connected from.

## 4. Containment and remediation
**Performed:** none (public recording).

**Recommended:** ask the user and their manager whether a support ticket exists, within 15 minutes. With no ticket, handle it like PUB-002: isolate, collect and remove the dump, reset credentials for sessions on the host. Either way, the dump file has to be removed.

## 5. Lessons learned
- The same rule covers a LOLBin (PUB-002) and a GUI tool (this case) once the allowlist names processes instead of folders.
- The "Create dump file" path always writes `<process>.DMP` to the user's Temp folder. A Sysmon 11 rule on `lsass*.dmp` anywhere would catch dumps made by tools that don't trigger Sysmon 10. Not built yet.

## 6. Handover
- **Status:** pending user confirmation (P1 clock running). Next: contact the user; if there's no answer within 15 minutes, isolate.
