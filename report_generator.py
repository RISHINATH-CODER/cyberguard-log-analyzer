"""JSON and CSV report writers."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

CSV_FIELDS = [
    "type", "severity", "title", "description", "count",
    "src_ip", "user", "first_seen", "last_seen",
]


def write_json_report(
    path: str | Path,
    events: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    unparsed_count: int,
) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": "CyberGuard",
        "summary": {
            "parsed_events": len(events),
            "unparsed_lines": unparsed_count,
            "findings": len(findings),
        },
        "findings": findings,
    }
    destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return destination


def write_csv_report(path: str | Path, findings: list[dict[str, Any]]) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(findings)
    return destination
