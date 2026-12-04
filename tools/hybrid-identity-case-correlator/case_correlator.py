#!/usr/bin/env python3
"""Correlate a small, normalized hybrid-identity event stream into an analyst case.

Offline by design: reads JSONL from disk and writes JSON/Markdown. It never connects
to a tenant, SIEM, identity provider, or network endpoint.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


WINDOW_MFA = 30 * 60
WINDOW_PRIVILEGE = 60 * 60
SENSITIVE_ACTIONS = {"role_grant", "auth_method_added", "credential_added"}


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    source: str
    kind: str
    actor: str
    event_id: str
    source_ip: str = ""
    target: str = ""
    detail: str = ""
    risk: str = ""
    evidence_sha256: str = ""

    def public(self, aliases: dict[tuple[str, str], str] | None = None, redact: bool = False) -> dict[str, str]:
        row = asdict(self)
        row["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        if redact:
            aliases = aliases or {}
            for field in ("actor", "source_ip", "target"):
                if row[field]:
                    row[field] = aliases[(field, row[field])]
            # Free-text fields can contain identifiers that the normalizer does not know about.
            row.pop("detail", None)
        return row


@dataclass(frozen=True)
class Signal:
    rule_id: str
    title: str
    points: int
    event_ids: tuple[str, ...]
    explanation: str


def parse_time(value: str, line_no: int) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"line {line_no}: invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"line {line_no}: timestamp must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def load_events(path: Path) -> list[Event]:
    events: list[Event] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_no}: invalid JSON: {exc.msg}") from exc
        required = ("timestamp", "source", "kind", "actor", "event_id")
        missing = [key for key in required if not raw.get(key)]
        if missing:
            raise ValueError(f"line {line_no}: missing required fields: {', '.join(missing)}")
        canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        events.append(
            Event(
                timestamp=parse_time(str(raw["timestamp"]), line_no),
                source=str(raw["source"]),
                kind=str(raw["kind"]).lower(),
                actor=str(raw["actor"]).strip().lower(),
                event_id=str(raw["event_id"]),
                source_ip=str(raw.get("source_ip", "")),
                target=str(raw.get("target", "")),
                detail=str(raw.get("detail", "")),
                risk=str(raw.get("risk", "")).lower(),
                evidence_sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            )
        )
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))


def detect(events: list[Event]) -> tuple[list[Signal], int]:
    signals: list[Signal] = []
    seen: set[tuple[str, ...]] = set()
    actors: dict[str, list[Event]] = {}
    for event in events:
        actors.setdefault(event.actor, []).append(event)

    for actor, timeline in actors.items():
        for denied in (event for event in timeline if event.kind == "mfa_denied"):
            for success in (event for event in timeline if event.kind == "signin_success"):
                seconds = (success.timestamp - denied.timestamp).total_seconds()
                if 0 <= seconds <= WINDOW_MFA and denied.source_ip and denied.source_ip == success.source_ip:
                    key = ("HYB-ID-001", denied.event_id, success.event_id)
                    if key not in seen:
                        seen.add(key)
                        signals.append(
                            Signal(
                                "HYB-ID-001",
                                "MFA denials followed by a successful sign-in from the same address",
                                4,
                                (denied.event_id, success.event_id),
                                f"{actor} had an MFA denial and then a successful sign-in from {success.source_ip} within 30 minutes.",
                            )
                        )

        for login in (event for event in timeline if event.kind == "signin_success" and event.risk in {"medium", "high"}):
            for action in (event for event in timeline if event.kind in SENSITIVE_ACTIONS):
                seconds = (action.timestamp - login.timestamp).total_seconds()
                if 0 <= seconds <= WINDOW_PRIVILEGE:
                    key = ("HYB-ID-002", login.event_id, action.event_id)
                    if key not in seen:
                        seen.add(key)
                        signals.append(
                            Signal(
                                "HYB-ID-002",
                                "Risk-marked sign-in followed by an identity or privilege change",
                                6,
                                (login.event_id, action.event_id),
                                f"A {login.risk}-risk sign-in by {actor} was followed within 60 minutes by {action.kind}.",
                            )
                        )

    score = min(10, sum(signal.points for signal in signals))
    return signals, score


def triage_priority(score: int) -> str:
    if score >= 8:
        return "High"
    if score >= 4:
        return "Medium"
    return "Informational"


def build_aliases(events: list[Event]) -> dict[tuple[str, str], str]:
    """Create report-local pseudonyms; the random key is never written to disk."""
    key = secrets.token_bytes(32)
    aliases: dict[tuple[str, str], str] = {}
    values = {
        "actor": {event.actor for event in events if event.actor},
        "source_ip": {event.source_ip for event in events if event.source_ip},
        "target": {event.target for event in events if event.target},
    }
    for field, items in values.items():
        prefix = {"actor": "user", "source_ip": "ip", "target": "target"}[field]
        for value in items:
            digest = hmac.new(key, f"{field}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()[:12]
            aliases[(field, value)] = f"{prefix}-{digest}"
    return aliases


def redact_text(value: str, aliases: dict[tuple[str, str], str]) -> str:
    """Replace known identifiers in rule explanations with their report-local aliases."""
    originals = sorted(aliases, key=lambda item: len(item[1]), reverse=True)
    for field, original in originals:
        value = value.replace(original, aliases[(field, original)])
    return value


def assess_data_quality(events: list[Event]) -> list[str]:
    """Report coverage limits without interpreting missing telemetry as benign."""
    findings: list[str] = []
    event_ids = Counter(event.event_id for event in events)
    duplicates = sorted(event_id for event_id, count in event_ids.items() if count > 1)
    if duplicates:
        findings.append(
            "Duplicate event_id values found: " + ", ".join(duplicates)
            + ". Preserve every row and verify source identity before relying on signal counts."
        )
    if any(event.kind in {"mfa_denied", "signin_success"} and not event.source_ip for event in events):
        findings.append(
            "One or more sign-in events have no source_ip; same-address MFA sequence coverage is incomplete."
        )
    if any(event.kind == "signin_success" and not event.risk for event in events):
        findings.append(
            "One or more successful sign-ins have no risk value; risk-marked sign-in coverage is incomplete."
        )
    if not any(event.kind in SENSITIVE_ACTIONS for event in events):
        findings.append(
            "No role, credential, or authentication-method change is present in the supplied window; this does not prove none occurred."
        )
    return findings


def render_markdown(
    events: list[Event],
    signals: list[Signal],
    score: int,
    evidence_class: str,
    quality_findings: list[str],
    input_sha256: str,
    source_counts: Counter[str],
    aliases: dict[tuple[str, str], str] | None = None,
) -> str:
    redact = aliases is not None
    priority = triage_priority(score)
    lines = [
        "# Hybrid identity investigation",
        "",
        f"**Evidence class:** {evidence_class} (operator-supplied; not independently verified)",
        f"**Triage priority:** {priority} — analyst review required",
        "**Analyst disposition:** not recorded by this tool",
        f"**Risk score:** {score}/10 (heuristic, not a probability)",
        f"**Events reviewed:** {len(events)}",
        f"**Normalized input SHA-256:** `{input_sha256}`",
        f"**Events by source:** {', '.join(f'{source}: {count}' for source, count in sorted(source_counts.items())) or 'none'}",
        "",
        "> This report is a triage aid. It does not prove account compromise or authorize containment.",
        "",
        "## Correlated signals",
        "",
    ]
    if not signals:
        lines.append("No configured sequence matched. This does not establish that the activity was benign.")
    else:
        for signal in signals:
            lines.extend(
                [
                    f"### {signal.rule_id}: {signal.title}",
                    f"{redact_text(signal.explanation, aliases or {}) if redact else signal.explanation}",
                    f"Evidence event IDs: {', '.join(signal.event_ids)}",
                    "",
                ]
            )
    lines.extend(["## Evidence boundaries", ""])
    if signals:
        lines.extend(
            [
                "The listed event IDs are evidence that the normalized input contains the stated sequence. Validate them against the preserved source export before deciding what happened.",
                "",
                "Context to check (leads only; not evidence that the activity was benign): approved MFA retry or VPN/shared egress for HYB-ID-001; an approved PIM/admin change, change ticket, actor authorization, and target role for HYB-ID-002.",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "No configured sequence matched. This tool does not generate evidence that an event was benign.",
                "",
            ]
        )
    lines.extend(["## Data quality and coverage", ""])
    if quality_findings:
        lines.extend(f"- {finding}" for finding in quality_findings)
    else:
        lines.append("- No configured data-quality warning was triggered; source completeness and authenticity remain unverified.")
    lines.append("")
    lines.extend(["## Timeline", "", "| UTC | Source | Event | Actor | IP | Target | Evidence SHA-256 |", "|---|---|---|---|---|---|---|"])
    for event in events:
        row = event.public(aliases, redact)
        lines.append(
            f"| {row['timestamp']} | {event.source} | {event.kind} | {row['actor']} | "
            f"{row['source_ip'] or '—'} | {row['target'] or '—'} | `{event.evidence_sha256[:16]}…` |"
        )
    lines.extend(
        [
            "",
            "## Analyst actions",
            "",
            "1. Confirm the user, device, IP ownership, and sign-in context with an independent source.",
            "2. Review the source records linked by event ID and preserve the original export.",
            "3. Check whether the identity change was approved and whether the target account is privileged.",
            "4. Record the decision, rationale, owner, and next update in the incident ticket.",
            "5. Follow the organisation's approved response process; this tool does not perform containment.",
            "",
            "## Limits",
            "",
            "The input is normalized JSONL. The score is a transparent heuristic and may miss events, duplicate events, or legitimate admin work. Synthetic examples are not production evidence.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="offline normalized JSONL event export")
    parser.add_argument("--out", type=Path, default=Path("case-out"), help="output directory")
    parser.add_argument(
        "--evidence-class",
        choices=("synthetic", "lab-observed", "public-benchmark", "production", "unspecified"),
        default="unspecified",
        help="operator-supplied origin classification; the tool cannot verify it",
    )
    parser.add_argument(
        "--redact-identities",
        action="store_true",
        help="pseudonymize actors/IPs/targets per report and omit free-text details",
    )
    args = parser.parse_args()

    try:
        events = load_events(args.events)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    signals, score = detect(events)
    aliases = build_aliases(events) if args.redact_identities else None
    quality_findings = assess_data_quality(events)
    input_sha256 = hashlib.sha256(args.events.read_bytes()).hexdigest()
    source_counts = Counter(event.source for event in events)
    args.out.mkdir(parents=True, exist_ok=True)
    case = {
        "schema_version": "1.0",
        "mode": "offline-triage",
        "evidence_class": args.evidence_class,
        "evidence_class_source": "operator-supplied; not independently verified",
        "triage_priority": triage_priority(score),
        "analyst_disposition": "not_recorded",
        "identity_redaction": "report-local pseudonyms; free-text detail omitted" if aliases is not None else "disabled",
        "score": score,
        "input_sha256": input_sha256,
        "event_counts_by_source": dict(sorted(source_counts.items())),
        "data_quality_findings": quality_findings,
        "signals": [
            {**asdict(signal), "explanation": redact_text(signal.explanation, aliases or {})}
            if aliases is not None else asdict(signal)
            for signal in signals
        ],
        "events": [event.public(aliases, aliases is not None) for event in events],
        "disclaimer": "Heuristic output for analyst review; not a verdict and not an automated response.",
    }
    (args.out / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.out / "case.md").write_text(
        render_markdown(
            events, signals, score, args.evidence_class, quality_findings, input_sha256, source_counts, aliases
        ),
        encoding="utf-8",
    )
    print(f"Wrote {args.out / 'case.json'} and {args.out / 'case.md'} ({len(events)} events, score {score}/10).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
