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

## Longer second start (14:30:54–14:35:49 UTC)

- The existing LabNet rule was inspected read-only and maps `127.0.0.1:8443` to `10.10.10.20:443`; it was not changed.
- `WAZUH01` was started headless again. Five HTTPS probes over more than a minute produced: one immediate connection refusal, two timeouts and two connection resets/aborts (`HTTP 000`).
- A framebuffer screenshot showed `Ubuntu 24.04.3 LTS wazuh01 tty1` at `wazuh01 login:`. This confirms the guest is at its login prompt; it does not confirm the state of its services.
- ACPI shutdown was requested. VirtualBox reported `poweroff` at 14:35:49 UTC. `DC01` and `WS01` remained off. No guest credentials were entered and no configuration was changed.

## Next safe diagnostic steps

1. Inspect the existing LabNet port-forward target and confirm the guest address without changing it.
2. Continue only with a visible console and an authorized interactive Ubuntu login to inspect manager/indexer/dashboard health. Never record credentials in this repository.
3. Keep `DC01` and `WS01` off until the SIEM host's state is understood.
