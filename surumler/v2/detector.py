#!/usr/bin/env python3
"""JSONL-based detector for the isolated Mirai training lab.

The detector reads recorded events only. It does not connect to devices,
execute commands, or download files.
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

DEFAULT_ACCOUNTS = {"admin"}
FAILED_ATTEMPT_THRESHOLD = 2
WINDOW_SECONDS = 60
WIDE_FAILED_ATTEMPT_THRESHOLD = 5
WIDE_WINDOW_SECONDS = 10 * 60
DOWNLOAD_COMMANDS = {"wget", "curl", "tftp", "ftpget"}
DOWNLOAD_EVENT_NAMES = {
    "simulated_download_command", "download_command", "download_attempt",
    "file_download_attempt", "file_transfer",
}


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 timestamp; timestamps without a zone are treated as UTC."""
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
    """Load valid JSONL events and return (events, invalid_line_count)."""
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
    return {key: value for key, value in event.items()
            if key not in {"_parsed_timestamp", "_line_number"}}


def _make_alert(event: dict[str, Any], rule_name: str, technique_id: str,
                severity: str, evidence: Iterable[dict[str, Any]]) -> dict[str, Any]:
    timestamp = event["_parsed_timestamp"].isoformat().replace("+00:00", "Z")
    return {
        "timestamp": timestamp,
        "source": str(event["source_ip"]),
        "rule_name": rule_name,
        "attack_technique_id": technique_id,
        "severity": severity,
        "evidence": [_public_event(item) for item in evidence],
    }


def detect_telnet_brute_force(events: list[dict[str, Any]],
                              threshold: int = FAILED_ATTEMPT_THRESHOLD,
                              window_seconds: int = WINDOW_SECONDS) -> list[dict[str, Any]]:
    """Detect fast bursts and slower/distributed failures for a Telnet service.

    Fast: threshold failures from the same source/service within 60 seconds.
    Wide: 5 failures for the same service within 10 minutes, across any sources.
    Evidence retains the source IP of every event in the detected sequence.
    """
    if threshold < 1 or window_seconds < 1:
        raise ValueError("threshold and window_seconds must be positive")
    alerts: list[dict[str, Any]] = []
    fast_windows: dict[tuple[str, str], deque[dict[str, Any]]] = defaultdict(deque)
    wide_windows: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    active_fast: set[tuple[str, str]] = set()
    active_wide: set[str] = set()
    fast_window = timedelta(seconds=window_seconds)
    wide_window = timedelta(seconds=WIDE_WINDOW_SECONDS)

    for event in events:
        if event.get("event") != "auth_failed":
            continue
        current_time = event["_parsed_timestamp"]
        source_key = (str(event["source_ip"]), str(event["service"]))
        service_key = str(event["service"])

        recent_fast = fast_windows[source_key]
        while recent_fast and current_time - recent_fast[0]["_parsed_timestamp"] > fast_window:
            recent_fast.popleft()
        if len(recent_fast) < threshold:
            active_fast.discard(source_key)
        recent_fast.append(event)
        fast_triggered = False
        if len(recent_fast) >= threshold and source_key not in active_fast:
            alerts.append(_make_alert(event, "TELNET_BRUTE_FORCE", "T1110.001",
                                      "medium", list(recent_fast)))
            active_fast.add(source_key)
            fast_triggered = True

        recent_wide = wide_windows[service_key]
        while recent_wide and current_time - recent_wide[0]["_parsed_timestamp"] > wide_window:
            recent_wide.popleft()
        if len(recent_wide) < WIDE_FAILED_ATTEMPT_THRESHOLD:
            active_wide.discard(service_key)
        recent_wide.append(event)
        # Avoid duplicating the alert on an event already caught by the fast path.
        distinct_sources = {str(item["source_ip"]) for item in recent_wide}
        already_caught_as_single_source_burst = (
            len(distinct_sources) == 1 and source_key in active_fast
        )
        if (len(recent_wide) >= WIDE_FAILED_ATTEMPT_THRESHOLD
                and service_key not in active_wide
                and not already_caught_as_single_source_burst):
            alerts.append(_make_alert(event, "TELNET_BRUTE_FORCE", "T1110.001",
                                      "medium", list(recent_wide)))
            active_wide.add(service_key)
    return alerts


def detect_default_account_success(events: list[dict[str, Any]],
                                   default_accounts: set[str] | None = None) -> list[dict[str, Any]]:
    """Alert on every successful login to a configured default account.

    V1 required a recent failure from the same source IP. V2 removes that
    prerequisite: a successful login to a known default account is itself
    significant in this deliberately configured lab.
    """
    configured = DEFAULT_ACCOUNTS if default_accounts is None else default_accounts
    accounts = {name.casefold() for name in configured}
    alerts: list[dict[str, Any]] = []
    for event in events:
        username = event.get("username")
        if event.get("event") == "auth_success" and isinstance(username, str) \
                and username.casefold() in accounts:
            alerts.append(_make_alert(event, "DEFAULT_ACCOUNT_SUCCESS", "T1078.001",
                                      "high", [event]))
    return alerts


def _command_basename(token: str) -> str:
    return token.strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].casefold()


def command_indicates_download(command: Any) -> bool:
    """Recognize common download utilities and BusyBox applets."""
    if not isinstance(command, str) or not command.strip():
        return False
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.strip().split()
    if not tokens:
        return False
    names = [_command_basename(token) for token in tokens]
    if names[0] in DOWNLOAD_COMMANDS:
        return True
    return names[0] == "busybox" and len(names) > 1 and names[1] in DOWNLOAD_COMMANDS


def detect_download_command(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect known download event labels or download-tool command indicators."""
    alerts: list[dict[str, Any]] = []
    for event in events:
        raw_name = event.get("event")
        event_name = raw_name.strip().casefold() if isinstance(raw_name, str) else ""
        if event_name in DOWNLOAD_EVENT_NAMES or command_indicates_download(event.get("command")):
            alerts.append(_make_alert(event, "POST_LOGIN_DOWNLOAD_COMMAND", "T1105",
                                      "high", [event]))
    return alerts


def analyze_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    alerts.extend(detect_telnet_brute_force(events))
    alerts.extend(detect_default_account_success(events))
    alerts.extend(detect_download_command(events))
    alerts.sort(key=lambda alert: (alert["timestamp"], alert["rule_name"]))
    return alerts


def run_detector(input_path: str | Path) -> tuple[list[dict[str, Any]], int]:
    events, invalid_lines = load_events(input_path)
    return analyze_events(events), invalid_lines


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze a Mirai lab JSONL log and print JSON alerts.")
    parser.add_argument("--input", required=True,
                        help="Path to a JSON Lines log file (for example: logs/auth.log)")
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
        print(f"Warning: skipped {invalid_lines} invalid or incomplete line(s).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
