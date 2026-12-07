"""The public replay must send each event only to rules written for its log
source, and report misses and unexpected matches so CI can gate on them."""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))

from replay_public import main, replay, routed  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"
ENCODED = {
    "Channel": SYSMON,
    "EventID": 1,
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -NoP -enc SQBFAFgA",
    "ParentImage": "C:\\Windows\\System32\\wscript.exe",
}


def test_routing_by_category_and_service():
    proc_rule = {"logsource": {"product": "windows", "category": "process_creation"}}
    sec_rule = {"logsource": {"product": "windows", "service": "security"}}
    assert routed(proc_rule, ENCODED)
    assert not routed(proc_rule, {**ENCODED, "EventID": 10})
    # Security 4688 is deliberately not routed to process_creation (field names differ).
    assert not routed(proc_rule, {"Channel": "Security", "EventID": 4688})
    assert routed(sec_rule, {"Channel": "Security", "EventID": 4720})
    assert not routed(sec_rule, ENCODED)


def _write(tmp_path, events, expect, incidental=None):
    rec = tmp_path / "rec.json"
    rec.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    entry = {"id": "rec", "file": "rec.json", "expect": expect}
    if incidental:
        entry["incidental"] = incidental
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"recordings": [entry]}), encoding="utf-8")
    return manifest


def _outcomes(report):
    return {r["rule"]: r["outcome"] for r in report["recordings"][0]["results"]}


def test_detected_missed_unexpected_and_incidental(tmp_path):
    clear = {"Channel": "Security", "EventID": 1102}
    manifest = _write(
        tmp_path,
        [ENCODED, clear],
        ["proc_creation_win_powershell_encoded_command", "proc_creation_win_certutil_download"],
        {"win_security_audit_log_cleared": "dataset preparation"},
    )
    out = _outcomes(replay(json.loads(manifest.read_text()), tmp_path))
    assert out["proc_creation_win_powershell_encoded_command"] == "detected"
    assert out["proc_creation_win_certutil_download"] == "missed"
    assert out["win_security_audit_log_cleared"] == "incidental"
    assert out["proc_access_win_lsass_memory_read"] == "quiet"


def test_strict_exit_code(tmp_path):
    ok = _write(tmp_path, [ENCODED], ["proc_creation_win_powershell_encoded_command"])
    assert main([str(ok), str(tmp_path), "--strict"]) == 0
    unexpected = _write(tmp_path, [ENCODED], [])
    assert main([str(unexpected), str(tmp_path), "--strict"]) == 1


def test_export_quirks_are_normalised(tmp_path):
    # NXLog exports name the provider SourceName and sometimes lower-case the channel.
    service = {
        "Channel": "system",
        "EventID": 7045,
        "SourceName": "Service Control Manager",
        "ImagePath": "%COMSPEC% /C start /b powershell -noP -enc SQBmAA==",
    }
    manifest = _write(tmp_path, [service], ["win_system_service_install_suspicious_path"])
    out = _outcomes(replay(json.loads(manifest.read_text()), tmp_path))
    assert out["win_system_service_install_suspicious_path"] == "detected"
