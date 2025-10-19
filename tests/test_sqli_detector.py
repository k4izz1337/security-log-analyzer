from datetime import datetime, timedelta

from analyzer import LogEntry
from detectors import SQLInjectionDetector

def mk(ts, ip, etype, msg):
    return LogEntry(
        timestamp=ts,
        severity="ERROR",
        src_ip=ip,
        event_type=etype,
        message=msg,
        raw="",
    )

def test_sqli_direct_event_type_triggers_once():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = SQLInjectionDetector()

    # message contains a SQLi pattern too, but the event_type is the primary trigger
    det.feed(mk(base, "10.0.0.22", "SQL_INJECTION_ATTEMPT", "user_input=\" OR 1=1--"))

    incs = det.results()
    assert len(incs) == 1
    inc = incs[0]
    assert inc["source_ip"] == "10.0.0.22"
    assert inc["at"] == base
    assert inc["rule"] == "Injection:SQLi"
    assert "snippet" in inc and "OR 1=1" in inc["snippet"]

def test_sqli_regex_fallback_triggers_on_message_when_type_is_other():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = SQLInjectionDetector()

    det.feed(mk(base, "10.0.0.23", "GET", "q=' UNION SELECT NULL,NULL--"))

    incs = det.results()
    assert len(incs) == 1
    assert incs[0]["source_ip"] == "10.0.0.23"
    assert incs[0]["at"] == base

def test_sqli_ignores_clean_messages():
    """Plain requests without SQLi patterns should not produce incidents."""
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = SQLInjectionDetector()

    det.feed(mk(base, "192.168.1.10", "GET", "/index.html 200"))
    det.feed(mk(base + timedelta(seconds=1), "192.168.1.11", "POST", "/login 200 user=john"))

    assert det.results() == []

def test_sqli_multiple_events_multiple_ips():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = SQLInjectionDetector()

    det.feed(mk(base + timedelta(seconds=1), "10.0.0.24", "SQL_INJECTION_ATTEMPT", "OR 1=1"))
    det.feed(mk(base + timedelta(seconds=2), "10.0.0.25", "GET", "x=' or '1'='1"))

    incs = det.results()
    ips = {i["source_ip"] for i in incs}
    assert len(incs) == 2
    assert ips == {"10.0.0.24", "10.0.0.25"}

def test_sqli_reset_clears_incidents():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = SQLInjectionDetector()

    det.feed(mk(base, "10.0.0.22", "SQL_INJECTION_ATTEMPT", "UNION SELECT"))
    assert len(det.results()) == 1

    det.reset()
    assert det.results() == []
