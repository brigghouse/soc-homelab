# WAZUH01 dashboard recheck — 2026-12-04

## Scope

Host-side startup and HTTPS reachability check for the existing `WAZUH01` VM. No guest login, configuration change, service command, agent enrollment, or simulation was performed.

## Observations

- A read-only inventory at 14:25:41 UTC showed `DC01`, `WS01`, and `WAZUH01` powered off, with `LabNet` enabled on `10.10.10.0/24` and DHCP disabled.
- `WAZUH01` was started headless at 14:25:59 UTC. VirtualBox reported its state as `running`.
- Host memory before startup: 16.8 GB free of 31.6 GB visible.
- A TCP connection to `127.0.0.1:8443` succeeded while the VM was running. This confirms only that a TCP listener/forward path accepted a connection.
- HTTPS `GET /` to `https://127.0.0.1:8443/` first timed out after 15 seconds (`HTTP 000`), then a later attempt was reset (`HTTP 000`). No dashboard response or TLS certificate was obtained.
- An ACPI power-button request was sent. The VM later reached `poweroff` at 14:28:16 UTC; the host TCP check then failed as expected.

## Assessment

This run does not confirm the dashboard, Wazuh manager/indexer health, guest IP, agents, event ingestion, or an alert. The earlier console observation that Ubuntu reached its login prompt remains the only guest-level boot evidence. No incident was generated and no data was changed intentionally.

## Next safe diagnostic steps

1. Inspect the existing LabNet port-forward target and confirm the guest address without changing it.
2. Start `WAZUH01` with a visible console and allow more startup time while checking only host-side reachability.
3. If the dashboard still does not respond, obtain Ian's authorization for guest login when required; never record credentials in this repository.
4. Keep `DC01` and `WS01` off until the SIEM host's state is understood.
