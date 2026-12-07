# PUB-004: Local backdoor account created on WORKSTATION6 through remote WMI

**Evidence class: public dataset.** OTRF recording `empire_wmic_add_user_backdoor` (MIT, 12,278 events), pinned in [`manifest.json`](../../detections/public-replay/manifest.json).

| Field | Value |
|---|---|
| Case ID | PUB-004 |
| First seen / last seen | 2020-09-14 12:06:01.826Z / 12:06:02Z |
| Priority / severity | P2 / High: lateral movement plus persistence on a second host |
| Disposition | **True positive** |
| Hosts / accounts | WORKSTATION5 (THESHIRE\pgustavo ran WMIC) → WORKSTATION6; new local account `backdoor` |
| MITRE ATT&CK | T1047 WMI; T1136.001 Create Account: Local Account |
| Rule | [`win_security_user_account_created`](../../detections/sigma/win_security_user_account_created.yml): 1 match (4720) |

## 1. Summary
A domain user ran `wmic /node:WORKSTATION6 process call create "net user /add backdoor <password>"`. On WORKSTATION6, WMI started `net.exe`, which created a local account named `backdoor`. The password was passed on the command line, so it is in the logs. This is remote execution followed by persistence.

## 2. Detection
Security 4720 on WORKSTATION6: user account `backdoor` created by `pgustavo`. The privileged-group rule did **not** fire: the 4728 that follows adds the account to the local `None` group (SID ending -513), which every new local account joins and which grants nothing. That is the correct near-miss behaviour.

## 3. Investigation

### Timeline (UTC)
| Time | Host | Source | What happened |
|---|---|---|---|
| 12:06:01.826 | WORKSTATION5 | Sysmon 1 | `WMIC.exe /node:WORKSTATION6 process call create "net user /add backdoor …"`, parent `powershell.exe`, user pgustavo |
| 12:06:02.316 | WORKSTATION6 | Sysmon 1 | `net user /add backdoor …`, parent **`WmiPrvSE.exe`** (the WMI provider host, which is what remote WMI looks like on the target) |
| 12:06:02.404 | WORKSTATION6 | Sysmon 1 | `net1 user /add …`, parent `net.exe` |
| 12:06:02 | WORKSTATION6 | Security 4720 | Account `backdoor` created; subject pgustavo |
| 12:06:02 | WORKSTATION6 | Security 4728 | `backdoor` added to `None` (default group, not privileged) |

### Evidence
- **For:** remote WMI from PowerShell, an account named `backdoor`, a password in clear text on the command line, and parent `WmiPrvSE.exe` on the target.
- **Against:** IT sometimes uses WMI to manage endpoints, but it does not create local accounts with net.exe and a clear-text password; that is what LAPS and Intune are for.
- **Missing:** no 4732 adding `backdoor` to local Administrators in this recording, so its privileges are unknown. Check before closing.
- **Credential exposure:** the password is in Sysmon and in the Security log on two hosts. In production, anyone with SIEM read access can see it.

## 4. Containment and remediation
**Performed:** none (public recording).

**Recommended:**
1. Disable and then delete `backdoor` on WORKSTATION6, after exporting its SID and group memberships.
2. Investigate how pgustavo got admin rights on WORKSTATION6.
3. Block remote WMI from user workstations (firewall rule for DCOM/WMI, allow only management hosts).
4. Mask command-line passwords in the SIEM.

## 5. Lessons learned
- A child of `WmiPrvSE.exe` creating accounts is a high-signal pattern worth its own rule (parent `WmiPrvSE.exe`, image `net.exe`/`net1.exe`, command line containing `user` and `/add`). Not built yet.
- Group 4728 to `None` is noise for privilege detection; the existing rule handles it correctly.

## 6. Handover
- **Status:** escalated (P2). Next: check local Administrators on WORKSTATION6 and pgustavo's other WMI activity in the last 7 days.
