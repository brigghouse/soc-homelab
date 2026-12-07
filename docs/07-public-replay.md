# Replaying the Sigma rules against public recordings

The unit tests in `detections/tests` show that each rule fires on hand-written true positives and stays quiet on hand-written near misses. They do not show how a rule behaves inside a real host log, where one attack step sits among thousands of ordinary events. This replay does that, on 13 recordings (78,909 events) from the [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) project.

**Evidence class: public dataset.** The recordings were made by the OTRF authors in their own lab in 2020. They are not my telemetry and not production data, and 13 recordings are not enough to estimate a false-positive rate. What they do give is a fixed, reproducible check that anyone can re-run.

## How to run it

```bash
cd detections
python public-replay/fetch.py public-replay/data      # downloads about 7 MB, checks SHA-256
python tools/replay_public.py public-replay/manifest.json public-replay/data --strict
```

[`manifest.json`](../detections/public-replay/manifest.json) pins every recording to an OTRF commit and a SHA-256, and says which rule should fire on it. The CI job runs the same commands on every push and fails if an expected rule misses or any rule matches where the manifest does not expect it.

The tool sends each event only to the rules written for its log source: Sysmon events 1, 10 and 13 to `process_creation`, `process_access` and `registry_set`, and the Security and System channels to rules for those services. Security event 4688 is not routed to process-creation rules, because its field names differ and translating them is a SIEM backend's job; this is a stated limit, not a silent one.

## Results

| Recording | ATT&CK | Events | Rule expected to fire | First run | After the fixes |
|---|---|---:|---|---|---|
| psh_lsass_memory_dump_comsvcs | T1003.001 | 184 | LSASS memory read | **missed** | detected, 2 of 68 routed events |
| rdp_interactive_taskmanager_lsass_dump | T1003.001 | 5,489 | LSASS memory read | **missed** | detected, 3 of 1,962 routed events |
| empire_dcsync_dcerpc_drsuapi_DsGetNCChanges | T1003.006 | 8,465 | DCSync replication rights | detected | detected, 3 of 381 |
| covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges | T1003.006 | 869 | DCSync replication rights | detected | detected, 3 of 193 |
| empire_persistence_registry_modification_run_keys_standard_user | T1547.001 | 40,569 | Run key persistence | **missed** | detected, 1 of 5,376 |
| empire_schtasks_creation_standard_user | T1053.005 | 1,297 | Scheduled task from a suspicious path | detected | detected, 1 of 1 |
| empire_launcher_vbs | T1059.001 | 2,067 | Encoded PowerShell | detected | detected, 1 of 5 |
| empire_shell_rpc_samr_smb_group_domain_admins_standard_user | T1069.002 | 1,749 | Domain group discovery | detected | detected, 2 of 2 |
| empire_wmic_add_user_backdoor | T1136.001 | 12,278 | User account created | detected | detected, 1 of 6,138 |
| empire_shell_net_localgroup_administrators | T1069.001 | 884 | none: local group, near miss for the domain rule | quiet | quiet |
| cmd_bitsadmin_download_psh_script | T1197 | 424 | none: BITS, near miss for the certutil rule | quiet | quiet |
| empire_psexec_dcerpc_tcp_svcctl | T1569.002 | 4,348 | Service install from a suspicious path, and encoded PowerShell | added later | detected, 1 of 10 and 1 of 6 |
| cmd_psexec_lsa_secrets_dump | T1003.004 | 286 | none: Sysinternals PsExec installs PSEXESVC from `%SystemRoot%`, near miss for the service rule | added later | quiet |

Across all 13 recordings and 13 rules there were no unexpected matches. Three recordings contain a Security log clear (event 1102) that the dataset authors ran before recording; the log-clear rule fires on it correctly, and the manifest lists it as incidental activity with that reason rather than counting it as a detection of the technique under test.

## What the first run found

**LSASS memory read (2 misses).** The rule ignored every source process under `C:\Windows\System32`. That folder also holds `rundll32.exe`, used with `comsvcs.dll MiniDump` to dump LSASS, and `taskmgr.exe`, which can create an LSASS dump. Both recordings were missed. The filter now names the system processes that open LSASS during normal operation (csrss, wininit, services, svchost, lsm, WmiPrvSE) and the Defender platform folder. In the RDP recording, `svchost.exe` opens LSASS 20 times with query-only rights; the rule's access mask list already excludes those, and they stay quiet.

**Run key persistence (1 miss).** The rule looked for Run values pointing into user-writable folders. Empire keeps the payload in the registry and sets the Run value to System32 PowerShell, so no folder matched. The rule now also fires when the Run value starts PowerShell, pwsh, `cmd /c`, mshta, wscript or cscript. The same recording has Defender writing an HKLM Run value for its tray icon in Program Files; that stays quiet and is now a near-miss test sample.

**My own manifest was wrong once.** I first expected no domain-group rule to fire on the SAMR recording, because its name describes the network side. The replay showed `net group "Domain Admins" /domain` and its `net1` child in the process log, so the match is a true positive and the manifest was corrected.

## Limits

- Five rules have no recording in this set: Kerberoasting RC4 tickets, privileged group membership, certutil download, whoami privilege discovery and audit log cleared as the technique under test. Their only evidence is still the unit samples.
- Counts are events in one host's export, not alerts in a SIEM, and say nothing about alert volume over a working day.
- The fixes were written after seeing the first 11 recordings, so those act as regression tests, not as an independent test set. The two PsExec recordings were added afterwards and passed without any rule change.

## Export quirks the replay handles

Adding the PsExec recordings showed two differences between this NXLog export and Sigma's field names: the provider is in `SourceName` (Sigma: `Provider_Name`), and some events give the channel as `security` instead of `Security`. Without handling them the service rule would have missed a real service install and the DCSync rule would have seen 314 instead of 381 Security events. The tool now maps `SourceName` to `Provider_Name` and compares channels without case; both are covered by a test. A SIEM's field mapping does the same job, and it is the kind of silent gap worth checking whenever a new log source is onboarded.
