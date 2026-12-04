#!/usr/bin/env python3
"""Create a privacy-minimized, source-linked case stub from a Wazuh JSONL export."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


EVIDENCE_CLASSES = ("synthetic", "lab-observed", "production", "unspecified")


def markdown_cell(value: Any) -> str:
    """Keep export-derived values inside their table cell in the Markdown report."""
    return str(value if value is not None else "unknown").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def utc_timestamp(value: Any, line_no: int) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"line {line_no}: missing timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"line {line_no}: invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"line {line_no}: timestamp must include a UTC offset")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def load_export(path: Path) -> tuple[list[dict[str, Any]], str, list[str]]:
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8-sig")
    records: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen_ids: Counter[str] = Counter()

    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_no}: invalid JSON: {exc.msg}") from exc
        if not isinstance(event, dict):
            raise ValueError(f"line {line_no}: expected a JSON object")

        alert_id = event.get("id")
        rule = event.get("rule")
        if not isinstance(alert_id, (str, int)) or not str(alert_id):
            raise ValueError(f"line {line_no}: missing Wazuh alert id")
        if not isinstance(rule, dict) or not str(rule.get("id", "")):
            raise ValueError(f"line {line_no}: missing rule.id")

        agent = event.get("agent") if isinstance(event.get("agent"), dict) else {}
        groups = rule.get("groups", [])
        if not isinstance(groups, list):
            groups = []
            warnings.append(f"line {line_no}: rule.groups was not a list; omitted")
        agent_id = str(agent.get("id", ""))
        if not agent_id:
            warnings.append(f"line {line_no}: agent.id missing; verify the manager/agent source")

        row = {
            "source_ref": f"{path.name}#L{line_no}",
            "alert_id": str(alert_id),
            "timestamp_utc": utc_timestamp(event.get("timestamp"), line_no),
            "agent_id": agent_id or None,
            "rule_id": str(rule["id"]),
            "rule_level": rule.get("level") if isinstance(rule.get("level"), int) else None,
            "rule_groups": [str(group) for group in groups if isinstance(group, (str, int))],
        }
        records.append(row)
        seen_ids[row["alert_id"]] += 1

    if not records:
        raise ValueError("export contains no alert records")
    duplicate_ids = sorted(alert_id for alert_id, count in seen_ids.items() if count > 1)
    if duplicate_ids:
        warnings.append(
            "Duplicate alert IDs retained without deduplication: " + ", ".join(duplicate_ids)
        )
    return records, digest, warnings


def render_markdown(case: dict[str, Any]) -> str:
    lines = [
        f"# Case {case['case_id']}",
        "",
        f"- **Evidence class:** {case['evidence_class']} (operator-supplied; not independently verified)",
        f"- **Case status:** {case['case_status']}",
        f"- **Triage priority:** {case['triage_priority']} (not set by the bundler)",
        f"- **Analyst disposition:** {case['analyst_disposition']}",
        f"- **Source export:** `{case['source_export']['name']}` ({case['source_export']['record_count']} records)",
        f"- **Source export SHA-256:** `{case['source_export']['sha256']}`",
        "",
        "## Alert references",
        "",
        "| Source line | Alert ID | Event time (UTC) | Agent ID | Rule ID | Level | Groups |",
        "|---|---|---|---|---|---:|---|",
    ]
    for event in case["alerts"]:
        level = event["rule_level"] if event["rule_level"] is not None else "unknown"
        groups = ", ".join(event["rule_groups"]) or "—"
        cells = (
            event["source_ref"], event["alert_id"], event["timestamp_utc"], event["agent_id"],
            event["rule_id"], level, groups,
        )
        lines.append("| " + " | ".join(markdown_cell(value) for value in cells) + " |")
    lines.extend(["", "## Data quality notes", ""])
    if case["warnings"]:
        lines.extend(f"- {warning}" for warning in case["warnings"])
    else:
        lines.append("- No configured bundler warning. This does not establish source completeness or authenticity.")
    lines.extend(
        [
            "",
            "## Analyst record — complete during investigation",
            "",
            "- **Evidence supporting the current hypothesis:**",
            "- **Evidence against / alternative explanation:**",
            "- **Missing telemetry / limitations:**",
            "- **Analyst disposition and rationale:**",
            "- **Next action, owner and due time:**",
            "- **Handover / receiving analyst acknowledgement:**",
            "",
            "## Handling limits",
            "",
            "The bundle intentionally omits raw logs, full_log, usernames, IP values, rule descriptions and hostnames. Keep the original export under the lab's access controls and use the source line references to retrieve records. The hash identifies the exact input bytes; it does not authenticate Wazuh or prove chain of custody. This tool does not assign incident priority, decide disposition, or perform response actions.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alerts_jsonl", type=Path, help="local Wazuh alerts.json export (one JSON object per line)")
    parser.add_argument("--case-id", required=True, help="analyst-assigned case identifier")
    parser.add_argument("--evidence-class", required=True, choices=EVIDENCE_CLASSES,
                        help="operator-supplied origin label; this tool cannot verify it")
    parser.add_argument("--out", type=Path, default=Path("case-bundle"), help="output directory")
    parser.add_argument("--force", action="store_true", help="replace case.json and case.md if they already exist")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", args.case_id):
        parser.error("case ID must be 1-80 letters, numbers, dots, underscores or hyphens")

    try:
        alerts, digest, warnings = load_export(args.alerts_jsonl)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        parser.error(str(exc))

    json_path = args.out / "case.json"
    markdown_path = args.out / "case.md"
    if not args.force and (json_path.exists() or markdown_path.exists()):
        parser.error(f"output already exists under {args.out}; choose another --out or pass --force")

    case = {
        "schema_version": "1.0",
        "case_id": args.case_id,
        "evidence_class": args.evidence_class,
        "evidence_class_source": "operator-supplied; not independently verified",
        "case_status": "New",
        "triage_priority": "not_set",
        "analyst_disposition": "unassessed",
        "recorded_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_export": {
            "name": args.alerts_jsonl.name,
            "sha256": digest,
            "record_count": len(alerts),
        },
        "warnings": warnings,
        "alerts": alerts,
        "analyst_record": {
            "evidence_for": [],
            "evidence_against": [],
            "missing_telemetry": [],
            "owner": None,
            "next_action": None,
            "due_by_utc": None,
            "handover_acknowledgement": None,
        },
        "disclaimer": "Reference bundle only; no incident verdict, priority assessment, or response action is generated.",
    }
    args.out.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown(case), encoding="utf-8")
    print(f"Wrote {json_path} and {markdown_path}; {len(alerts)} source-linked alert(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
