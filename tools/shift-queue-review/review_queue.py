#!/usr/bin/env python3
"""Review a SOC queue CSV for completeness without inventing incident metrics."""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from pathlib import Path

REQUIRED = (
    "queue_id", "case_id", "source", "alert_id", "rule_id", "first_seen_utc",
    "host", "account", "priority", "status", "owner", "evidence_for",
    "evidence_against", "decision", "next_action", "due_by", "handover_note",
)
VALID_PRIORITIES = {"P1", "P2", "P3", "Informational"}
VALID_DECISIONS = {
    "True positive", "Benign true positive", "False positive", "Undetermined",
}
OPEN_STATUSES = {"New", "Investigating", "Review", "Escalated", "Open"}


def load_rows(path: Path) -> tuple[list[dict[str, str]], list[str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        headers = reader.fieldnames or []
        missing_headers = [name for name in REQUIRED if name not in headers]
        rows = list(reader)
    if missing_headers:
        return rows, [f"Missing required columns: {', '.join(missing_headers)}"]
    return rows, []


def review(rows: list[dict[str, str]], header_findings: list[str]) -> tuple[str, bool]:
    findings = list(header_findings)
    priorities: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    decisions: Counter[str] = Counter()
    exercise_ids: set[str] = set()
    seen_queue_ids: set[str] = set()

    for line, row in enumerate(rows, start=2):
        prefix = f"row {line}"
        for name in REQUIRED:
            if not (row.get(name) or "").strip():
                findings.append(f"{prefix}: blank {name}")
        queue_id = (row.get("queue_id") or "").strip()
        if queue_id and queue_id in seen_queue_ids:
            findings.append(f"{prefix}: duplicate queue_id {queue_id}")
        seen_queue_ids.add(queue_id)

        priority = (row.get("priority") or "").strip()
        if priority:
            priorities[priority] += 1
            if priority not in VALID_PRIORITIES:
                findings.append(f"{prefix}: unrecognised priority {priority!r}")
        status = (row.get("status") or "").strip()
        if status:
            statuses[status] += 1
        decision = (row.get("decision") or "").strip()
        if decision:
            decisions[decision] += 1
            if decision not in VALID_DECISIONS:
                findings.append(f"{prefix}: decision is guidance/free text, not a recorded disposition")
        exercise_id = (row.get("exercise_id") or "").strip()
        if exercise_id:
            exercise_ids.add(exercise_id)
        handover_note = (row.get("handover_note") or "").strip()
        if status in OPEN_STATUSES and not handover_note:
            findings.append(f"{prefix}: open item has no handover note")

    def counts(values: Counter[str]) -> str:
        return ", ".join(f"{key}: {values[key]}" for key in sorted(values)) or "none"

    lines = [
        "# SOC queue review",
        "",
        f"- Rows: {len(rows)}",
        f"- Priorities: {counts(priorities)}",
        f"- Statuses: {counts(statuses)}",
        f"- Recorded dispositions: {counts(decisions)}",
        f"- Exercise labels: {', '.join(sorted(exercise_ids)) or 'none detected'}",
        "",
    ]
    if exercise_ids:
        lines += [
            "> Tabletop/exercise data detected. Do not report SLA, MTTA, MTTR, alert-volume, or operational performance metrics from this queue.",
            "",
        ]
    lines.append("## Review findings")
    if findings:
        lines.extend(f"- {item}" for item in findings)
    else:
        lines.append("- No schema or disposition consistency issues found by this review.")
    lines += [
        "",
        "This report checks queue hygiene only. It does not validate source events, rule correctness, analyst decisions, or SIEM ingestion.",
    ]
    return "\n".join(lines) + "\n", bool(findings)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue_csv", type=Path, help="Queue CSV to review")
    parser.add_argument("--output", type=Path, help="Write Markdown report to this path")
    args = parser.parse_args()
    rows, header_findings = load_rows(args.queue_csv)
    report, has_findings = review(rows, header_findings)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    else:
        print(report, end="")
    return 1 if has_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
