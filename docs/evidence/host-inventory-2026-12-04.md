# SOC lab host inventory

Observed (UTC): 2026-12-04 13:48:53

> This is a read-only inventory of VirtualBox definitions and host-side network settings. It does not confirm guest boot, domain health, agent connectivity, or alert ingestion.

## Virtual machines

| Name | Registered | State | Guest OS | vCPU | RAM (MB) |
|---|---|---|---|---:|---:|
| DC01 | True | poweroff | Windows Server 2022 (64-bit) | 2 | 4096 |
| WS01 | True | poweroff | Windows 11 (64-bit) | 2 | 4096 |
| WAZUH01 | True | poweroff | Ubuntu (64-bit) | 4 | 8192 |

## NAT network

| Name | Network | Enabled | DHCP |
|---|---|---|---|
| LabNet | 10.10.10.0/24 | Yes | No |

## Evidence boundary

VirtualBox metadata is not guest telemetry. Check the guest console, domain services, Wazuh agents and received alerts separately before claiming the lab is operational.

