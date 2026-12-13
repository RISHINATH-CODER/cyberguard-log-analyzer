from detector import analyze_events
from log_parser import parse_log_line


def test_parser_extracts_expected_fields():
    line = '2026-12-13T09:15:00Z level=WARNING event=login_failed user=sam src_ip=192.0.2.5 message="Bad password"'
    event = parse_log_line(line, 3)
    assert event is not None
    assert event["event"] == "login_failed"
    assert event["user"] == "sam"
    assert event["src_ip"] == "192.0.2.5"
    assert event["line_number"] == 3


def test_parser_rejects_invalid_timestamp():
    assert parse_log_line("not a valid event") is None


def test_repeated_failed_logins_trigger_finding():
    events = [
        {"event": "login_failed", "src_ip": "192.0.2.1", "user": "sam",
         "timestamp": "2026-12-13T09:00:00+00:00", "message": "bad password", "line_number": i}
        for i in range(1, 4)
    ]
    findings = analyze_events(events, threshold=3)
    assert any(item["type"] == "repeated_failed_login" for item in findings)


def test_below_threshold_does_not_trigger_repeated_login_finding():
    events = [
        {"event": "login_failed", "src_ip": "192.0.2.1", "user": "sam",
         "timestamp": "2026-12-13T09:00:00+00:00", "message": "bad password", "line_number": i}
        for i in range(1, 3)
    ]
    findings = analyze_events(events, threshold=3)
    assert not any(item["type"] == "repeated_failed_login" for item in findings)


def test_keyword_indicator_is_flagged_for_review():
    event = {"event": "malware_detected", "src_ip": "unknown", "user": "pc",
             "timestamp": "2026-12-13T09:00:00+00:00",
             "message": "malware_detected by scanner", "raw": "", "line_number": 1}
    findings = analyze_events([event])
    assert any(item["type"] == "keyword_indicator" for item in findings)
