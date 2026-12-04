# WAZUH01 dashboard login page — 2026-12-04

## Scope

Credential-free host-side check of the already configured VirtualBox port forward while WAZUH01 was running. No dashboard login, guest shell, API request, configuration change, agent enrollment, or alert simulation was performed.

## Observations

- VirtualBox reported WAZUH01 as running from 15:21:24 UTC. The existing LabNet rule maps 127.0.0.1:8443 to 10.10.10.20:443; the rule was inspected, not changed.
- A TLS certificate was presented with subject CN=wazuh-dashboard and SAN IP Address=127.0.0.1. Windows did not trust its self-signed chain. To keep verification enabled, the presented certificate was supplied as a one-command CA file for this local check only; no Windows trust store setting was changed. This is a local trust-on-first-use check, not proof of a publicly trusted certificate identity.
- At 15:27:47 UTC, HTTPS GET / returned 302 Found with Location /app/login? and header osd-name: wazuh01.
- Following the redirect returned HTTP 200 from /app/login. The HTML title is Wazuh and its injected build metadata reports OpenSearch Dashboards 2.19.6 and Wazuh 4.14.9.
- The VM console was at the `wazuh01 login:` prompt; no console login was made during this check.

## Assessment

This confirms that the local HTTPS forward reaches a responsive Wazuh-branded dashboard frontend and that its unauthenticated login page loads. It does not establish Wazuh manager or indexer health, API authentication, agent connectivity, event ingestion, detection behavior, or any lab-observed incident. DC01 and WS01 were not started.

## Next step

Continue with a read-only, authenticated service/API health check after console access works. Do not publish credentials or raw telemetry. Keep the three observed-case milestone open until real event IDs and source records have been captured.
