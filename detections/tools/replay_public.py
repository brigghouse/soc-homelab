"""Replay public Windows recordings through the Sigma rules in ../sigma.

The unit tests prove each rule fires on hand-written true positives and stays
quiet on hand-written near misses. They cannot show how a rule behaves on a
whole recording, where the attack sits among hundreds or thousands of ordinary
events. This script does that for recordings from the OTRF Security-Datasets
project (MIT licence), which are flat JSON lines exported from real Windows
hosts while a known technique was run.

For each recording it reports, per rule: how many events reached the rule's
log source, how many matched, and whether that is what the manifest expects.
A match the manifest does not expect is reported as unexpected: a false
positive, or an attack step the manifest did not anticipate. A match the
manifest lists as incidental, with a reason, is real activity in the recording
that is not the technique under test (for example the Security log clear the
dataset authors ran before recording). With --strict the exit code is 1 when
any expected rule misses or any match is unexpected, so CI can gate on it.

Routing from Sigma log source to recording events:

* category process_creation  -> Sysmon EventID 1
* category process_access    -> Sysmon EventID 10
* category registry_set      -> Sysmon EventID 13
* service security / system  -> Channel Security / System

Security 4688 process events are not routed to process_creation: their field
names differ (NewProcessName, no ParentImage on older hosts) and mapping them
would need the field translation a SIEM backend does. That limit is stated in
the output rather than hidden.

Usage:
    python replay_public.py MANIFEST.json DATA_DIR [--json OUT] [--strict]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections import Counter

from sigma_eval import load_rule, matches

SYSMON = "Microsoft-Windows-Sysmon/Operational"
CATEGORY_ROUTES = {
    "process_creation": (SYSMON, {1}),
    "process_access": (SYSMON, {10}),
    "registry_set": (SYSMON, {13}),
}
SERVICE_ROUTES = {"security": "Security", "system": "System"}

HERE = pathlib.Path(__file__).resolve().parent
RULES_DIR = HERE.parent / "sigma"


def normalise(event: dict) -> dict:
    """Map export field names to the Sigma names the rules use.

    NXLog exports (as in OTRF) name the provider ``SourceName``; Sigma rules
    use ``Provider_Name``. Channel casing also varies between exports
    ("security" and "Security"), so it is compared case-insensitively.
    """
    if "Provider_Name" not in event and "SourceName" in event:
        event = {**event, "Provider_Name": event["SourceName"]}
    return event


def routed(rule: dict, event: dict) -> bool:
    """True when the event comes from the log source the rule is written for."""
    source = rule.get("logsource", {})
    channel = str(event.get("Channel", "")).lower()
    try:
        event_id = int(event.get("EventID"))
    except (TypeError, ValueError):
        return False
    category = source.get("category")
    if category:
        if category not in CATEGORY_ROUTES:
            raise NotImplementedError(f"no route for category {category}")
        want_channel, want_ids = CATEGORY_ROUTES[category]
        return channel == want_channel.lower() and event_id in want_ids
    service = source.get("service")
    if service:
        if service not in SERVICE_ROUTES:
            raise NotImplementedError(f"no route for service {service}")
        return channel == SERVICE_ROUTES[service].lower()
    return False


def read_events(path: pathlib.Path):
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield line_number, json.loads(line)
            except json.JSONDecodeError:
                print(f"warning: {path.name}:{line_number} is not JSON, skipped", file=sys.stderr)


def replay(manifest: dict, data_dir: pathlib.Path) -> dict:
    rules = {p.stem: load_rule(str(p)) for p in sorted(RULES_DIR.glob("*.yml"))}
    report = {"recordings": [], "rules": sorted(rules)}
    for entry in manifest["recordings"]:
        path = data_dir / entry["file"]
        expected = set(entry.get("expect", []))
        incidental = entry.get("incidental", {})
        unknown = (expected | set(incidental)) - rules.keys()
        if unknown:
            raise SystemExit(f"{entry['file']}: manifest names unknown rules {sorted(unknown)}")
        total = 0
        channels = Counter()
        routed_counts = Counter()
        hits: dict[str, list[int]] = {name: [] for name in rules}
        for line_number, event in read_events(path):
            event = normalise(event)
            total += 1
            channels[str(event.get("Channel", "?")).lower()] += 1
            for name, rule in rules.items():
                if routed(rule, event):
                    routed_counts[name] += 1
                    if matches(rule, event):
                        hits[name].append(line_number)
        results = []
        for name in rules:
            fired = bool(hits[name])
            if name in expected:
                outcome = "detected" if fired else "missed"
            elif fired and name in incidental:
                outcome = "incidental"
            else:
                outcome = "unexpected" if fired else "quiet"
            results.append({
                "rule": name,
                "events_routed": routed_counts[name],
                "matches": len(hits[name]),
                "lines": hits[name][:20],
                "outcome": outcome,
                **({"reason": incidental[name]} if outcome == "incidental" else {}),
            })
        report["recordings"].append({
            "id": entry["id"],
            "file": entry["file"],
            "technique": entry.get("technique"),
            "events": total,
            "sysmon_events": channels[SYSMON.lower()],
            "security_events": channels["security"],
            "expected_rules": sorted(expected),
            "results": results,
        })
    return report


def summary(report: dict) -> str:
    lines = []
    totals = Counter()
    for rec in report["recordings"]:
        outcomes = Counter(r["outcome"] for r in rec["results"])
        totals.update(outcomes)
        lines.append(
            f"{rec['id']}: {rec['events']} events "
            f"({rec['sysmon_events']} Sysmon, {rec['security_events']} Security); "
            f"expected {', '.join(rec['expected_rules']) or 'none'}"
        )
        for r in rec["results"]:
            if r["outcome"] != "quiet":
                lines.append(
                    f"    {r['outcome']:<10} {r['rule']}: {r['matches']} of {r['events_routed']} routed events"
                    + (f" (lines {', '.join(map(str, r['lines'][:5]))})" if r["lines"] else "")
                )
    lines.append(
        "total: "
        + ", ".join(f"{k} {totals[k]}" for k in ("detected", "missed", "unexpected", "incidental", "quiet"))
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("manifest", type=pathlib.Path)
    parser.add_argument("data_dir", type=pathlib.Path)
    parser.add_argument("--json", type=pathlib.Path, help="write the full report here")
    parser.add_argument("--strict", action="store_true", help="exit 1 on any miss or unexpected match")
    args = parser.parse_args(argv)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    report = replay(manifest, args.data_dir)
    print(summary(report))
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    failed = [
        (rec["id"], r["rule"], r["outcome"])
        for rec in report["recordings"]
        for r in rec["results"]
        if r["outcome"] in ("missed", "unexpected")
    ]
    if args.strict and failed:
        for rec_id, rule, outcome in failed:
            print(f"FAIL {outcome}: {rule} on {rec_id}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
