# WAZUH01 first-boot observation

Observed on 2026-12-04 during a controlled start of the existing VirtualBox VM. This is a host-side operational record, not an incident report.

## Observations

- Before start: host had 16.0 GB free RAM; `WAZUH01` is configured for 8 GB RAM and 4 vCPUs. The two Windows lab VMs were left off.
- `WAZUH01` reached the console prompt `Ubuntu 24.04.3 LTS wazuh01 tty1` / `wazuh01 login:`.
- During boot, the console displayed Wazuh dashboard startup output and later messages starting the indexer and manager. This does not prove those services became healthy.
- The host-side port check on `127.0.0.1:8443` did not yield a successful HTTPS response: one request timed out during TLS and a later request returned `HTTP 000` with a connection-aborted error. The dashboard is not confirmed reachable.
- A follow-up host inventory at 2026-12-04 13:55:56 UTC reported the VM `poweroff`; `DC01` and `WS01` were also `poweroff`.

## Evidence boundary

The guest reached a login prompt, which confirms that the Ubuntu guest booted to a console. No login was attempted, no guest configuration was changed, no Windows VM or simulation was started, and no Wazuh alert or agent connectivity was observed. Do not claim that the SIEM is operational until its internal services, dashboard and agent/event path are verified.

## Next diagnostic step

With authorized console access, inspect `systemctl status wazuh-indexer wazuh-manager wazuh-dashboard`, guest IP/network configuration, and the dashboard listener. Then start the Windows guests one at a time and verify agent enrollment before generating one harmless event.
