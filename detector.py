"""Simple, explainable defensive detections for CyberGuard."""
from __future__ import annotations

from collections import Counter
from typing import Any

REVIEW_TERMS = {
    "privilege_escalation": ("Privilege escalation indicator", "HIGH"),
    "malware_detected": ("Malware detection event", "HIGH"),
    "suspicious_process": ("Suspicious process indicator", "MEDIUM"),
    "account_locked": ("Account lockout event", "LOW"),
}


def analyze_events(events: list[dict[str, Any]], threshold: int = 5) -> list[dict[str, Any]]:
    """Create findings from repeated failed logins and review keywords."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")

    findings: list[dict[str, Any]] = []
    failed_groups: Counter[tuple[str, str]] = Counter()

    for event in events:
        if event.get("event") == "login_failed":
            failed_groups[(event.get("src_ip", "unknown"), event.get("user", "unknown"))] += 1

        searchable = " ".join((
            str(event.get("event", "")),
            str(event.get("message", "")),
            str(event.get("raw", "")),
        )).lower()
        for term, (title, severity) in REVIEW_TERMS.items():
            if term in searchable:
                findings.append({
                    "type": "keyword_indicator",
                    "severity": severity,
                    "title": title,
                    "description": f"Review line {event.get('line_number', '?')}: matched '{term}'.",
                    "count": 1,
                    "src_ip": event.get("src_ip", "unknown"),
                    "user": event.get("user", "unknown"),
                    "first_seen": event.get("timestamp", ""),
                    "last_seen": event.get("timestamp", ""),
                })

    for (src_ip, user), count in sorted(failed_groups.items()):
        if count >= threshold:
            matching = [
                event for event in events
                if event.get("event") == "login_failed"
                and event.get("src_ip", "unknown") == src_ip
                and event.get("user", "unknown") == user
            ]
            findings.append({
                "type": "repeated_failed_login",
                "severity": "MEDIUM",
                "title": "Repeated failed login attempts",
                "description": f"{count} failed login events for user '{user}' from {src_ip}.",
                "count": count,
                "src_ip": src_ip,
                "user": user,
                "first_seen": matching[0].get("timestamp", ""),
                "last_seen": matching[-1].get("timestamp", ""),
            })

    return findings
