# Detections as code (Sigma)

Portable versions of the lab's detections, written in [Sigma](https://sigmahq.io/) so the same logic can run in Wazuh, Splunk or Elastic. Every rule is validated against the Sigma spec, unit-tested against true-positive and false-positive events, and converted to Splunk SPL and Elastic (ECS) queries on every push.

```
sigma/            13 Sigma rules, one per file
tests/samples/    tp.json (must fire) and fp.json (must stay quiet) for each rule
tests/            pytest suite
tools/            sigma_eval.py (small matcher for the tests), convert.sh
queries/          generated Splunk and Elastic queries (do not edit by hand)
```

## Coverage

| Rule | ATT&CK | Log source | Level |
|---|---|---|---|
| [PowerShell launched with an encoded command](sigma/proc_creation_win_powershell_encoded_command.yml) | T1059.001 | Sysmon 1 / 4688 | high |
| [Scheduled task pointing to a user-writable path](sigma/proc_creation_win_schtasks_create_suspicious_path.yml) | T1053.005 | Sysmon 1 / 4688 | medium |
| [Domain privileged group enumeration with net.exe](sigma/proc_creation_win_net_domain_group_discovery.yml) | T1069.002 | Sysmon 1 / 4688 | low |
| [Whoami privilege discovery from a script host](sigma/proc_creation_win_whoami_privilege_discovery.yml) | T1033 | Sysmon 1 / 4688 | low |
| [Certutil used to download or decode](sigma/proc_creation_win_certutil_download.yml) | T1105, T1140 | Sysmon 1 / 4688 | high |
| [Run key persistence to a user-writable path or script interpreter](sigma/registry_set_win_run_key_user_writable.yml) | T1547.001 | Sysmon 13 | medium |
| [LSASS memory read by an unexpected process](sigma/proc_access_win_lsass_memory_read.yml) | T1003.001 | Sysmon 10 | high |
| [User account created](sigma/win_security_user_account_created.yml) | T1136 | Security 4720 | low |
| [Member added to a privileged group](sigma/win_security_member_added_privileged_group.yml) | T1098 | Security 4728/4732/4756 | high |
| [Kerberos TGS with RC4 (possible Kerberoasting)](sigma/win_security_kerberoasting_rc4_tgs.yml) | T1558.003 | Security 4769 | medium |
| [Replication rights used by a non-DC account (possible DCSync)](sigma/win_security_dcsync_replication_rights.yml) | T1003.006 | Security 4662 | high |
| [Security audit log cleared](sigma/win_security_audit_log_cleared.yml) | T1070.001 | Security 1102 | high |
| [Service installed with a suspicious image path](sigma/win_system_service_install_suspicious_path.yml) | T1543.003, T1569.002 | System 7045 | high |

The Kerberoasting and DCSync rules match the attack path documented in my [AD pentest lab](https://github.com/brigghouse/ad-pentest-corp-domain-compromise): these are the detections a blue team would need to catch it.

## Run it

```bash
cd detections
pip install -r requirements.txt
sigma check sigma/          # spec validation
pytest -q tests             # 13 rules x (metadata, TP, FP) + unique IDs
tools/convert.sh            # regenerate queries/
```

CI runs the same three steps: [`.github/workflows/detections.yml`](../.github/workflows/detections.yml). The build fails if a rule breaks the spec, misses a true positive, fires on a false positive, or if `queries/` is out of date.

## Public replay

CI also replays every rule against 11 pinned OTRF Security-Datasets recordings and fails on a missed expected detection or an unexpected match. Results, the three misses the first run found and how they were fixed: [../docs/07-public-replay.md](../docs/07-public-replay.md).

```bash
python public-replay/fetch.py public-replay/data
python tools/replay_public.py public-replay/manifest.json public-replay/data --strict
```

## How I write a rule

1. Start from the technique and the log event that proves it (for example 4769 with encryption type `0x17` for Kerberoasting).
2. Write the narrowest selection that catches it, then add `filter_*` blocks for the known-good noise (machine accounts, Defender, OneDrive).
3. Add at least one true-positive and one false-positive event, including a "near miss" that looks similar but is benign.
4. Record the remaining false positives in the rule so the analyst knows what to check during triage.

## Limits, stated plainly

- The sample events are hand-written from the Windows and Sysmon event schemas, not exported from a production SIEM. They test the rule logic, not field mappings in a specific deployment.
- `tools/sigma_eval.py` implements only the Sigma features these rules use (listed in its docstring) and refuses anything else. Real matching happens in the SIEM, using the converted queries.
- Brute force and password spraying need counting over time (Sigma correlation rules); in the lab they are covered by the Wazuh frequency rule 100101 in [`configs/wazuh/local_rules.xml`](../configs/wazuh/local_rules.xml).
