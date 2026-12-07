# PUB-001: DCSync by a user account from WORKSTATION5

**Evidence class: public dataset.** OTRF Security-Datasets recording `empire_dcsync_dcerpc_drsuapi_DsGetNCChanges` (MIT), pinned in [`manifest.json`](../../detections/public-replay/manifest.json). Recorded by the OTRF authors in their lab in 2020. I did not generate this activity; the case practises triage on someone else's real host logs. Account names are the dataset's lab accounts.

| Field | Value |
|---|---|
| Case ID | PUB-001 |
| First seen / last seen | 2020-09-21 22:58:57Z (WORKSTATION5, Sysmon UtcTime) / 22:59:08Z (MORDORDC) |
| Priority | P1: credential theft against a domain controller |
| Severity | Critical: every domain hash, including krbtgt, should be treated as exposed |
| Disposition | **True positive** |
| Hosts / accounts | WORKSTATION5 (172.18.39.5), MORDORDC (172.18.38.5) / THESHIRE\pgustavo |
| MITRE ATT&CK | T1003.006 OS Credential Dumping: DCSync |
| Rule | [`win_security_dcsync_replication_rights`](../../detections/sigma/win_security_dcsync_replication_rights.yml): 3 matches (Security 4662, replay lines 5126–5128) |

## 1. Summary
A normal user account, `pgustavo`, asked the domain controller for directory replication (`DS-Replication-Get-Changes` and `-All`). Domain controllers replicate with their own computer accounts, so a user doing this means the account was used to pull password hashes. The request came from PowerShell on WORKSTATION5. Treat the domain as compromised.

## 2. Detection
Three 4662 events on MORDORDC at the same second, `AccessMask 0x100` (control access), with the replication GUIDs `1131f6aa-…` (Get-Changes) and `1131f6ad-…` (Get-Changes-All) on the domain object. The subject is a user, not a name ending in `$`, so the rule's machine-account filter does not apply.

## 3. Investigation

### Timeline (UTC)
| Time | Host | Source | What happened |
|---|---|---|---|
| 22:58:57.805 | WORKSTATION5 | Sysmon 1 | `whoami /user` run as THESHIRE\pgustavo (operator checks context) |
| 22:59:08 | MORDORDC | Security 4769 | Kerberos service ticket for `MORDORDC$` requested from `172.18.39.5` |
| 22:59:08 | MORDORDC | Security 4624 | Network logon (type 3, Kerberos) for pgustavo from `172.18.39.5`; logon ID `0x69099c7` |
| 22:59:08 | MORDORDC | Security 4662 ×3 | Same logon ID exercises Get-Changes and Get-Changes-All on the domain |
| 22:59:08 | WORKSTATION5 | Sysmon 3 | `powershell.exe` connects to 172.18.38.5 on 135 (RPC endpoint mapper), then 49674 (dynamic RPC, DRSUAPI) |

**Time zone trap:** the Security events carry `EventTime 18:59:08`, the DC's local time (UTC−4). Sysmon's `UtcTime` on the workstation says 22:59. They are the same second; I converted everything to UTC before building the timeline.

### Evidence
- **For:** user (not machine) account; both replication rights in one second; the 4624 logon ID links the 4662 events to a network logon from 172.18.39.5; on that host `powershell.exe`, not a DC service, opened the RPC connections.
- **Against / alternatives:** the Entra Connect (Azure AD Connect) sync account legitimately replicates. Ruled out: this domain has no `MSOL_` account in the recording, and pgustavo logs on interactively to a workstation. In production I would check the account against the approved-replicators list by SID, not by name.
- **Missing:** no PowerShell 4104 script block on WORKSTATION5 for the DCSync itself, so the tool is known only from the recording's name (Empire), not seen in the logs.

### Analysis
A user account requesting both replication rights from a workstation's PowerShell process, through DRSUAPI, matches DCSync. No allowlisted replicator explains it. True positive.

## 4. Containment and remediation
**Performed:** none. This is a public recording.

**Recommended in production:**
1. Isolate WORKSTATION5 with the EDR and preserve memory.
2. Disable pgustavo and reset its password twice; review where it is an administrator.
3. Reset `krbtgt` twice, waiting for replication between resets, because golden tickets are possible.
4. Find who granted pgustavo replication rights, or which privileged credential was used, and remove them.
5. Hunt for other 4662 replication events by non-`$` accounts in the last 30 days.

## 5. Lessons learned
- The Sigma rule fired correctly. The correlation that made the case clear came from the 4624 logon ID and the workstation's Sysmon 3, so the playbook should tell analysts to pivot on `SubjectLogonId`.
- Time zones differ between log sources in this dataset; a SIEM normalises them, but a manual timeline must too.

## 6. Handover
- **Status:** escalated to incident response (P1). Next action: confirm isolation of WORKSTATION5 and start the krbtgt reset plan.
- **Summary for the next shift:** "DCSync by pgustavo from WORKSTATION5 at 22:59Z, confirmed by 4624 logon ID and DRSUAPI traffic. Treat all domain hashes as exposed."
