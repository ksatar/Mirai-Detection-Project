#!/usr/bin/env python3
"""Small JSONL-based detector for the isolated Mirai training lab.

The detector reads recorded events only. It does not connect to devices,
execute commands, or download files.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

DEFAULT_ACCOUNTS = {"admin"}
FAILED_ATTEMPT_THRESHOLD = 2
WINDOW_SECONDS = 60
DOWNLOAD_PREFIXES = ("wget ", "tftp ", "busybox wget ")


def parse_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp; timestamps without a zone are treated as UTC."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")

    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_events(input_path: str | Path) -> tuple[list[dict[str, Any]], int]:
    """Load valid JSONL events and return (events, invalid_line_count).

    Empty lines are ignored. Invalid JSON, non-object JSON, missing required
    fields, and invalid timestamps are counted and skipped rather than aborting
    the entire analysis.
    """
    events: list[dict[str, Any]] = []
    invalid_lines = 0
    required_fields = ("timestamp", "source_ip", "service", "event")

    with Path(input_path).open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue

            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("JSON record must be an object")

                for field in required_fields:
                    if field not in record or record[field] in (None, ""):
                        raise ValueError(f"missing required field: {field}")

                parsed_record = dict(record)
                parsed_record["_parsed_timestamp"] = parse_timestamp(record["timestamp"])
                parsed_record["_line_number"] = line_number
                events.append(parsed_record)
            except (json.JSONDecodeError, TypeError, ValueError):
                invalid_lines += 1

    events.sort(key=lambda item: item["_parsed_timestamp"])
    return events, invalid_lines


def _public_event(event: dict[str, Any]) -> dict[str, Any]:
    """Remove detector-only metadata before placing an event in alert evidence."""
    return {
        key: value
        for key, value in event.items()
        if key not in {"_parsed_timestamp", "_line_number"}
    }


def _make_alert(
    event: dict[str, Any],
    rule_name: str,
    technique_id: str,
    severity: str,
    evidence: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    timestamp = event["_parsed_timestamp"].isoformat().replace("+00:00", "Z")
    return {
        "timestamp": timestamp,
        "source": str(event["source_ip"]),
        "rule_name": rule_name,
        "attack_technique_id": technique_id,
        "severity": severity,
        "evidence": [_public_event(item) for item in evidence],
    }


def detect_telnet_brute_force(
    events: list[dict[str, Any]],
    threshold: int = FAILED_ATTEMPT_THRESHOLD,
    window_seconds: int = WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Alert once when a source/service burst first reaches the failure threshold."""
    if threshold < 1 or window_seconds < 1:
        raise ValueError("threshold and window_seconds must be positive")

    alerts: list[dict[str, Any]] = []
    windows: dict[tuple[str, str], deque[dict[str, Any]]] = defaultdict(deque)
    active_bursts: set[tuple[str, str]] = set()
    window = timedelta(seconds=window_seconds)

    for event in events:
        if event.get("event") != "auth_failed":
            continue

        key = (str(event["source_ip"]), str(event["service"]))
        recent = windows[key]
        current_time = event["_parsed_timestamp"]

        while recent and current_time - recent[0]["_parsed_timestamp"] > window:
            recent.popleft()

        # A new burst may alert again after the previous window falls below threshold.
        if len(recent) < threshold:
            active_bursts.discard(key)

        recent.append(event)
        if len(recent) >= threshold and key not in active_bursts:
            alerts.append(
                _make_alert(
                    event,
                    "TELNET_BRUTE_FORCE",
                    "T1110.001",
                    "medium",
                    list(recent),
                )
            )
            active_bursts.add(key)

    return alerts


def detect_default_account_success(
    events: list[dict[str, Any]],
    default_accounts: set[str] | None = None,
    window_seconds: int = WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Detect a configured default account succeeding after a recent failure."""
    configured_accounts = DEFAULT_ACCOUNTS if default_accounts is None else default_accounts
    accounts = {name.casefold() for name in configured_accounts}
    window = timedelta(seconds=window_seconds)
    failures_by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        if event.get("event") == "auth_failed":
            failures_by_source[str(event["source_ip"])].append(event)

    alerts: list[dict[str, Any]] = []
    for event in events:
        username = event.get("username")
        if event.get("event") != "auth_success" or not isinstance(username, str):
            continue
        if username.casefold() not in accounts:
            continue

        current_time = event["_parsed_timestamp"]
        recent_failures = [
            failure
            for failure in failures_by_source.get(str(event["source_ip"]), [])
            if timedelta(0) <= current_time - failure["_parsed_timestamp"] <= window
        ]
        if recent_failures:
            alerts.append(
                _make_alert(
                    event,
                    "DEFAULT_ACCOUNT_SUCCESS",
                    "T1078.001",
                    "high",
                    [*recent_failures, event],
                )
            )

    return alerts


def detect_download_command(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect simulated download events or download-tool command prefixes."""
    alerts: list[dict[str, Any]] = []

    for event in events:
        command = event.get("command")
        normalized_command = command.strip().casefold() if isinstance(command, str) else ""
        command_parts = normalized_command.split()
        is_download_event = event.get("event") == "simulated_download_command"
        has_download_prefix = bool(command_parts) and (
            command_parts[0] in {"wget", "tftp"}
            or command_parts[:2] == ["busybox", "wget"]
        )

        if is_download_event or has_download_prefix:
            alerts.append(
                _make_alert(
                    event,
                    "POST_LOGIN_DOWNLOAD_COMMAND",
                    "T1105",
                    "high",
                    [event],
                )
            )

    return alerts


def analyze_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run all v1 detection rules and return chronologically ordered alerts."""
    alerts = []
    alerts.extend(detect_telnet_brute_force(events))
    alerts.extend(detect_default_account_success(events))
    alerts.extend(detect_download_command(events))
    alerts.sort(key=lambda alert: (alert["timestamp"], alert["rule_name"]))
    return alerts


def run_detector(input_path: str | Path) -> tuple[list[dict[str, Any]], int]:
    events, invalid_lines = load_events(input_path)
    return analyze_events(events), invalid_lines


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze a Mirai lab JSONL log and print JSON alerts."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to a JSON Lines log file (for example: logs/auth.log)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_argument_parser().parse_args(argv)

    try:
        alerts, invalid_lines = run_detector(args.input)
    except OSError as error:
        print(f"Input error: {error}", file=sys.stderr)
        return 1

    for alert in alerts:
        print(json.dumps(alert, ensure_ascii=False))

    if invalid_lines:
        print(
            f"Warning: skipped {invalid_lines} invalid or incomplete line(s).",
            file=sys.stderr,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
