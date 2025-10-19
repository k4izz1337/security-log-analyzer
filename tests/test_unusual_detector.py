from datetime import datetime
from analyzer import LogEntry
from detectors import UnusualAccessDetector

def mk(ts, ip, etype, msg):
    return LogEntry(ts, "ERROR", ip, etype, msg, "")

def test_unusual_direct_type_triggers():
    base = datetime(2025,7,3,10,0,0)
    d = UnusualAccessDetector()
    d.feed(mk(base, "10.0.0.23", "UNUSUAL_ACCESS", "/etc/passwd"))
    inc = d.results()
    assert len(inc) == 1
    assert inc[0]["source_ip"] == "10.0.0.23"
    assert inc[0]["path"] == "/etc/passwd"
    assert inc[0]["at"] == base

def test_unusual_fallback_on_message_path():
    base = datetime(2025,7,3,10,0,0)
    d = UnusualAccessDetector()
    d.feed(mk(base, "10.0.0.25", "GET", "download /var/log/auth.log please"))
    inc = d.results()
    assert len(inc) == 1
    assert "/var/log/auth.log" in (inc[0]["path"] or "")

def test_unusual_ignores_clean():
    base = datetime(2025,7,3,10,0,0)
    d = UnusualAccessDetector()
    d.feed(mk(base, "192.168.1.10", "GET", "/index.html 200"))
    assert d.results() == []
