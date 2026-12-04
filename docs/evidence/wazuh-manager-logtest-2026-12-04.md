# WAZUH01 manager health and simulated rule match — 2026-12-04

## Scope

A local check of the existing Wazuh lab. WAZUH01 was accessed through its VirtualBox console. One synthetic SSH authentication event was submitted to Wazuh's interactive `wazuh-logtest` rule-testing sandbox. No agent telemetry or real account data was used.

## Manager recovery and health

- Guest OS: Ubuntu Server 24.04.3 LTS. Wazuh reported by the dashboard: 4.14.9; `wazuh-logtest` identified itself as v4.14.9.
- The manager had failed to start because `/var/ossec/var/start-script-lock` contained PID `794`, and `ps` confirmed that PID was not running. I moved the stale lock directory aside under a dated name as a reversible backup, then started `wazuh-manager`.
- `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat` returned `active` for all four services after recovery.
- `curl -k https://127.0.0.1:55000/` returned `Unauthorized: No authorization token provided`, confirming a response from the local API without authenticating. The API is reachable on guest loopback; no API bind setting was changed.
- `agent_control -l` listed manager `000` as Active/Local. Registered agents `001` (DC01) and `002` (WS01) were Disconnected. No Windows hosts were started, enrolled, or connected during this check.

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

WAZUH01 manager, indexer, dashboard and Filebeat are active, and a built-in SSH rule match is reproducible in `wazuh-logtest`. The end-to-end Windows telemetry path remains unverified because DC01 and WS01 agents are disconnected. Next: safely boot the lab endpoints, verify agent connectivity and event collection, then capture a source-linked alert and triage it with a near-miss.

## Safety and cleanup

No user was created, no external host was contacted, and no credentials or tokens are recorded here. The temporary host-side API and SSH port forwards were removed after inspection; the existing dashboard-only forward remains. WAZUH01 was left running so the lab can be inspected. The stale lock was moved, not deleted.

## Follow-up: DC01 boot attempt

After the rule test, I started DC01 headless to see whether its registered agent would reconnect. The VM remained at the Windows boot spinner during this observation; Wazuh still listed agent 001 as Disconnected. No user interaction or endpoint simulation was performed on DC01. The end-to-end telemetry milestone therefore remains open.
