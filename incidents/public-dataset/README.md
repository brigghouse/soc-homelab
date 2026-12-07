# Analyst cases on public recordings

PUB-001 to PUB-006 are written from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) recordings (MIT) that the [public replay](../../docs/07-public-replay.md) runs in CI; PUB-007 from a pinned Phishing Pot sample. Each recording is pinned by commit and SHA-256 in [`manifest.json`](../../detections/public-replay/manifest.json), so every timestamp and field quoted here can be checked against the source.

**Evidence class: public dataset.** The OTRF authors generated this activity in their own lab in 2020. These are not my alerts and not production incidents. "Performed" actions are always none; responses are recommendations.

| ID | Case | ATT&CK | Verdict | What it practises |
|---|---|---|---|---|
| [PUB-001](PUB-001-dcsync-from-workstation.md) | DCSync by a user account from a workstation | T1003.006 | True positive, critical | Pivot from 4662 to 4624 logon ID to the source host; time-zone normalisation |
| [PUB-002](PUB-002-lsass-dump-comsvcs.md) | LSASS dump with rundll32 + comsvcs.dll | T1003.001 | True positive | A LOLBin my first rule missed |
| [PUB-003](PUB-003-fileless-run-key.md) | Run key that runs a payload hidden in the registry | T1547.001 | True positive (+ benign Defender near miss) | Decoding the payload without running it; IOC extraction |
| [PUB-004](PUB-004-remote-account-via-wmic.md) | Backdoor account created through remote WMI | T1047, T1136.001 | True positive | Correlating two hosts; the `None` group near miss |
| [PUB-005](PUB-005-domain-admins-discovery.md) | Domain Admins enumeration vs. local group near miss | T1069.002 | Low-severity true positive | Deciding not to escalate; correcting my own wrong expectation |
| [PUB-006](PUB-006-lsass-dump-task-manager.md) | LSASS dump from Task Manager | T1003.001 | True positive, pending user confirmation | Legitimate-use check before isolation; 1,962 noisy events that must stay quiet |
| [PUB-007](PUB-007-phishing-userinfo-url.md) | Customs-fee phishing with a `microsoft.com@host` link (Phishing Pot, CC BY-NC 4.0) | T1566.002 | True positive | Reported-email triage with [`email-triage`](../../tools/email-triage/README.md) |
