"""Parsing utilities for CyberGuard's documented timestamped log format."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
import re
from typing import Any

TIMESTAMP_RE = re.compile(r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)")
FIELD_RE = re.compile(r'(?P<key>[a-zA-Z_]+)=(?P<value>"[^"]*"|\S+)')


def _parse_timestamp(value: str) -> datetime | None:
    normalized = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def parse_log_line(line: str, line_number: int = 0) -> dict[str, Any] | None:
    """Parse one timestamped line; return None when no valid timestamp is present."""
    raw = line.strip()
    match = TIMESTAMP_RE.match(raw)
    if not match:
        return None

    timestamp = _parse_timestamp(match.group("timestamp"))
    if timestamp is None:
        return None

    fields = {m.group("key"): m.group("value").strip('"') for m in FIELD_RE.finditer(raw)}
    return {
        "timestamp": timestamp.isoformat(),
        "level": fields.get("level", "INFO").upper(),
        "event": fields.get("event", "unclassified").lower(),
        "user": fields.get("user", "unknown"),
        "src_ip": fields.get("src_ip", "unknown"),
        "message": fields.get("message", raw),
        "raw": raw,
        "line_number": line_number,
    }


def parse_log_file(path: str | Path) -> tuple[list[dict[str, Any]], int]:
    """Return parsed events and the number of lines that could not be parsed."""
    events: list[dict[str, Any]] = []
    unparsed_count = 0
    with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            event = parse_log_line(line, line_number)
            if event is None:
                unparsed_count += 1
            else:
                events.append(event)
    return events, unparsed_count
