# PUB-005: Domain Admins enumeration, and the local-group near miss

**Evidence class: public dataset.** Two OTRF recordings (MIT), both pinned in [`manifest.json`](../../detections/public-replay/manifest.json):
`empire_shell_rpc_samr_smb_group_domain_admins_standard_user` (positive) and `empire_shell_net_localgroup_administrators` (near miss).

| Field | Value |
|---|---|
| Case ID | PUB-005 |
| Times | Positive 2020-09-21 08:09:15Z · near miss 2020-09-21 23:18:51Z |
| Priority / severity | P3 / Low on its own; raise it when it appears with other alerts for the same user |
| Disposition | Positive: **true positive, low severity (discovery)** · Near miss: no alert, correct |
| Accounts | THESHIRE\sbeavers (positive), THESHIRE\pgustavo (near miss) |
| MITRE ATT&CK | T1069.002 Domain Groups (positive); T1069.001 Local Groups (near miss) |
| Rule | [`proc_creation_win_net_domain_group_discovery`](../../detections/sigma/proc_creation_win_net_domain_group_discovery.yml) |

## 1. Summary
`powershell.exe` ran `net group "Domain Admins" /domain` as sbeavers. This lists who to target next. On its own it is low severity: admins and helpdesk run it too. In the second recording, `net localgroup Administrators` (local, not domain) correctly did not raise this alert.

## 2. Detection and timelines

**Positive**

| Time (UTC) | Source | What happened |
|---|---|---|
| 08:09:15.428 | Sysmon 1 | `net.exe group "Domain Admins" /domain`, parent `powershell.exe` (PID 5724), user sbeavers |
| 08:09:15.453 | Sysmon 1 | `net1 group "Domain Admins" /domain`, parent `net.exe` |
| same second | network | The query travels to the DC as SAMR over SMB (which gives the recording its name) |

Rule result: 2 matches (net and net1). In a SIEM, deduplicate on parent process ID so this is one alert.

**Near miss**

| Time (UTC) | Source | What happened |
|---|---|---|
| 23:18:51.777 | Sysmon 1 | `net.exe localgroup Administrators`, parent `powershell.exe`, user pgustavo |
| 23:18:51.874 | Sysmon 1 | `net1 localgroup Administrators` |

Rule result: no match. Correct: local group discovery is a different technique and far noisier.

## 3. Analysis
- **Why still a true positive:** the rule did what it is for. The question for the analyst is context. Parent `powershell.exe` (not `cmd.exe` opened by a helpdesk user) and a user who is not in IT raise it. Without other alerts for sbeavers, record it, tag the user and move on; don't escalate.
- **My own mistake, worth keeping:** I first expected no alert on this recording, because its name says "RPC SAMR" and I read that as "no process". The replay showed the `net.exe` process. I fixed the manifest. Lesson: read the events, not the file name.

## 4. Response
**Performed:** none. **Recommended:** none on its own. Correlate with other alerts for sbeavers over 24 hours (credential access, lateral movement). If any appear, this becomes part of that incident's timeline.

## 5. Handover
- **Status:** closed as low-severity true positive; user tagged for 24 h.
