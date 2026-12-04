# Wazuh dashboard API access restored — 2026-12-04

## Scope

Restore the existing dashboard-to-Wazuh-API integration in the isolated WAZUH01 VM. No new API account was created, no API listener was exposed, and no credential or token was recorded here.

## Finding and repair

- The Wazuh dashboard frontend was reachable, but the `wazuh-wui` password stored in `/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml` returned HTTP 401 when tested against the manager API.
- The local Wazuh installation credential archive contained the matching API credentials. Authentication using its `wazuh-wui` entry succeeded; credentials were handled inside the VM and were never printed or copied to this repository.
- Before changing configuration, I kept a dated backup of the prior `wazuh.yml` next to the original, with its original ownership and permissions. I synchronized the existing `wazuh-wui` password in `wazuh.yml` from the installation archive and restarted only `wazuh-dashboard`.
- `systemctl is-active wazuh-dashboard` returned `active` after restart. The API remains bound to guest loopback at `127.0.0.1:55000`; the only host port forward is the pre-existing local dashboard forward `127.0.0.1:8443`.

## Authenticated verification

Using `wazuh-wui`, I obtained a JWT in shell memory (never displayed) and queried the manager API:

- `GET /manager/status`: API error `0`, a valid manager service-status response.
- `GET /agents/summary/status`: API error `0`; `active: 1`, `disconnected: 1`, `never_connected: 0`, `pending: 0`, `total: 2`; configuration `synced: 2` of `2`.
- `agent_control -l` independently showed DC01 agent `001` as Active and WS01 agent `002` as Disconnected at the final check.
- DC01's Windows Wazuh service is running. Its local log recorded a temporary server-unavailable interval followed by a successful reconnect to the manager on TCP 1514 at `2026-12-04 19:20:59 UTC`.
- Manager, indexer, dashboard and Filebeat systemd units had all been confirmed active; the dashboard remained active after its restart.

This confirms the Wazuh-wui credential, manager API authentication, and authenticated status endpoints work. It does not mean both Windows agents are online: WS01 is still disconnected. Optional manager modules may show stopped in `/manager/status` while the main systemd units are active.

## Safety and remaining work

The manager API bind address was not changed. No temporary API/SSH port forward remains. The local backup allows rollback; it contains the prior dashboard configuration and should stay access-controlled. No user or password was added, and no secrets or raw telemetry were published.

Next: restore WS01 agent connectivity, then open the dashboard and verify its agent/status views against the authenticated API summary.
