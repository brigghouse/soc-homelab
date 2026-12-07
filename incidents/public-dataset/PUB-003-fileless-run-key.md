# PUB-003: Fileless Run key persistence that hides its payload in the registry

**Evidence class: public dataset.** OTRF recording `empire_persistence_registry_modification_run_keys_standard_user` (MIT, 40,569 events), pinned in [`manifest.json`](../../detections/public-replay/manifest.json). The same recording contains a benign Run key write by Defender, kept as the near miss.

| Field | Value |
|---|---|
| Case ID | PUB-003 |
| First seen | 2020-09-04 07:06:21.311Z |
| Priority / severity | P2 / High: a C2 agent survives logon on a user workstation |
| Disposition | **True positive** (Updater value). The Defender Run value in the same recording is benign; neither the old nor the fixed rule fires on it. |
| Host / account | WORKSTATION5 (dataset host) / SID `…-1104` (standard user) |
| MITRE ATT&CK | T1547.001 Registry Run Keys; T1059.001 PowerShell; T1562.002 Disable Windows Event Logging |
| Rule | [`registry_set_win_run_key_user_writable`](../../detections/sigma/registry_set_win_run_key_user_writable.yml) (after commit `cc5eb07`) |

## 1. Summary
PowerShell wrote a 1,899-character Base64 script into `HKCU\Software\Microsoft\Windows\CurrentVersion\Debug`. It then added a Run value, `Updater`, that reads that value back and runs it hidden at every logon. Decoded, the script disables PowerShell script block logging and connects to `http://10.10.10.5/login/process.php`. This is an Empire stager: a persistent C2 agent.

## 2. Detection
Two Sysmon 13 events in the same millisecond, both from `powershell.exe` PID 5376:

| Key | Value (shortened) |
|---|---|
| `HKU\…-1104\Software\Microsoft\Windows\CurrentVersion\Debug` | `SQBGACgAJABQAFMAVgBF…` (Base64, UTF-16LE) |
| `HKU\…-1104\Software\Microsoft\Windows\CurrentVersion\Run\Updater` | `powershell.exe -c "$x=$((gp HKCU:Software\Microsoft\Windows\CurrentVersion Debug).Debug);powershell -Win Hidden -enc $x"` |

The original rule looked only for Run values pointing to AppData, Temp, Public or ProgramData. This value points to System32 PowerShell, so it was missed.

## 3. Investigation

### What the payload does (decoded, not executed)
1. Checks the PowerShell version, then uses reflection on `cachedGroupPolicySettings` to switch off `ScriptBlockLogging` for the session, so the analyst loses event 4104.
2. Builds a `WebClient` with an Internet Explorer 11 user agent and the system proxy credentials.
3. Decodes the server from Base64: `http://10.10.10.5`, path `/login/process.php`.
4. Downloads and decrypts the next stage with a static key (not reproduced here).

### Near miss in the same recording
At 07:08:01.140, `MsMpEng.exe` (Defender) writes `HKLM\…\Run\WindowsDefender` = `"%ProgramFiles%\Windows Defender\MSASCuiL.exe"`: a signed product binary in Program Files, written by the product itself. The fixed rule does not fire on it; it is now a near-miss test sample.

### Evidence
- **For:** payload stored in an unrelated key name (`Debug`), Run value starting hidden PowerShell with `-enc`, logging bypass, hard-coded C2 URL.
- **Against:** IT login scripts sometimes start PowerShell from a Run key. Those point to a script file on a share or in Program Files; they do not read code back out of the registry or disable logging.
- **Missing:** the recording ends before the next logon, so the C2 connection the Run key would make is not shown.

### IOCs
- Registry: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Debug`
- Network: `http://10.10.10.5/login/process.php` (private lab address)
- User agent: `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko`

## 4. Containment and remediation
**Performed:** none (public recording).

**Recommended:**
1. Isolate the host and delete both values (export them first as evidence).
2. Block the C2 address and search proxy logs for the path `/login/process.php` across the estate.
3. Find how the first PowerShell session started (initial access).
4. Move the logging policy off the host: script block logging through GPO, plus AMSI, plus an EDR that sees the reflection bypass.

## 5. Lessons learned
- "Points to a user-writable folder" is only one way Run key persistence looks. Fileless variants point to a trusted interpreter. The rule now covers both, with the trade-off (IT login scripts) written in its `falsepositives`.
- A second, independent signal: Sysmon 13 writing a value of more than 1,000 Base64 characters under `HKCU\Software\Microsoft\Windows\CurrentVersion`. Not built yet.

## 6. Handover
- **Status:** escalated (P2). Next: proxy search for the C2 path, owner: network team.
