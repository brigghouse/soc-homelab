# WAZUH01 manager health and simulated rule match — 2026-12-04

## Scope

A local check of the existing Wazuh lab. It began with one synthetic SSH authentication event submitted to Wazuh's interactive `wazuh-logtest` sandbox, then continued with harmless simulations on the isolated DC01 endpoint to verify the agent-to-manager alert path. No pre-existing or personal account activity was used.

## Manager recovery and health

- Guest OS: Ubuntu Server 24.04.3 LTS. Wazuh reported by the dashboard: 4.14.9; `wazuh-logtest` identified itself as v4.14.9.
- The manager had failed to start because `/var/ossec/var/start-script-lock` contained PID `794`, and `ps` confirmed that PID was not running. I moved the stale lock directory aside under a dated name as a reversible backup, then started `wazuh-manager`.
- `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat` returned `active` for all four services after recovery.
- `curl -k https://127.0.0.1:55000/` returned `Unauthorized: No authorization token provided`, confirming a response from the local API without authenticating. The API is reachable on guest loopback; no API bind setting was changed.
- At the first manager-health check, `agent_control -l` listed manager `000` as Active/Local. Registered agents `001` (DC01) and `002` (WS01) were Disconnected; no Windows hosts had yet been started during that initial check. See the later DC01 sections for the follow-up.

## Rule-engine simulation

Submitted to `sudo /var/ossec/bin/wazuh-logtest`:

```text
Nov 19 15:27:39 wazuh01 sshd[1234]: Invalid user soclab-test from 192.0.2.50 port 4444 ssh2
```

Observed output:

- Phase 1 parsed the timestamp, hostname and `sshd` program.
- Phase 2 decoded `sshd`, source IP `192.0.2.50`, source port `4444`, and username `soclab-test`.
- Phase 3 matched rule `5710`, level `5`, description `sshd: Attempt to login using a non-existent user`, groups `syslog`, `sshd`, `authentication_failed`, `invalid_login`.
- The rule metadata included MITRE techniques `T1110.001` and `T1021.004`; Wazuh printed `Alert to be generated` in the testing output.

The address is from the documentation-only TEST-NET-1 range. The event is deliberately synthetic, and its embedded date is only test input. `wazuh-logtest` evaluates rules in a sandbox: this is a genuine observed rule-engine match, not an alert delivered by an agent, indexed in the dashboard, retained in `alerts.json`, or evidence of an actual login attempt.

## Assessment and next milestone

At the end of the initial check, WAZUH01's manager, indexer, dashboard and Filebeat were active, and a built-in SSH rule match was reproducible in `wazuh-logtest`. At that point the Windows telemetry path was still unverified. The later sections record the subsequent DC01 connection and source-linked alerts; WS01 remains disconnected.

## Safety and cleanup

No external host was contacted, and no credentials or tokens are recorded here. A later controlled check created one disabled lab account without a password and removed it immediately; the creation and deletion records are documented below. The temporary host-side API and SSH port forwards were removed after inspection; the existing dashboard-only forward remains. WAZUH01 was left running. The stale lock was moved, not deleted.

## Follow-up: DC01 boot attempt

After the rule test, I started DC01 headless to see whether its registered agent would reconnect. The VM remained at the Windows boot spinner during this observation; Wazuh still listed agent 001 as Disconnected. No user interaction or endpoint simulation was performed on DC01. The end-to-end telemetry milestone therefore remains open.

## End-to-end custom detection and near-miss

- Once DC01 reached the desktop, its registered Wazuh agent (ID `001`) changed to `Active`. The manager confirmed the agent remained active after the simulations. WS01 stayed disconnected.
- Through VirtualBox Guest Control, I ran the harmless command `Write-Output "SOC-LAB-SIMULATION-2026-12-04"` using PowerShell `-EncodedCommand`. It performs no account, file, registry, service or network changes.
- Wazuh recorded the resulting Sysmon process-creation event in `/var/ossec/logs/alerts/alerts.json` at `2026-12-04T18:46:36.775Z`. The persisted alert matched custom rule `100120`, level `10`, with MITRE techniques `T1059.001` and `T1027`; its description identifies an encoded PowerShell command. The public record omits the account name and private IP from the raw event.
- For a one-event near-miss, I ran a normal PowerShell `-Command` that printed `SOC-LAB-NEARMISS-2026-12-04`. I filtered the 25 most recent manager alert records to DC01; the resulting entries contained routine level-3 process/logon events and no `100120` match. This is a single controlled near-miss, not a false-positive-rate evaluation.
- This confirms the custom detection is loaded, receives a Sysmon event from an active Wazuh agent, and writes a level-10 alert to the manager. It is lab-observed evidence, not production telemetry. The earlier `wazuh-logtest` result remains a separate sandboxed baseline check.

## Remaining evidence gaps

WS01 is still disconnected. The SOC case should next capture the alert with source references, analyst triage and a second benign scenario from a connected endpoint. Rule-quality claims remain limited to one true-positive simulation and one near-miss.

A case-level analyst record for the event is published as [`LAB-OBS-001`](../../incidents/lab-observed/LAB-OBS-001-encoded-powershell.md). Its disposition is a benign true positive; raw telemetry remains local.

## Disabled account lifecycle validation

- Using a temporary script on DC01, I created one domain account in a disabled state with no password, confirmed that state, and removed the account in `finally`. It was not added to a group and never authenticated.
- The manager recorded Security Event ID 4720 as custom rule `100110` level 8 at `2026-12-04T18:57:57.074Z`, then Event ID 4726 as rule `60111` level 8 at `18:57:57.667Z`. Each matching record occurred once at capture time. The task-specific hashes and redacted analyst decision are in [`LAB-OBS-002`](../../incidents/lab-observed/LAB-OBS-002-temporary-account.md).
- The account name and raw telemetry are excluded from GitHub. The temporary script was removed from the host work folder and guest `C:\Windows\Temp`. No password was set.
