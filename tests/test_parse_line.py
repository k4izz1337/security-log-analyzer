from datetime import datetime
from analyzer import parse_line

def test_parse_line_get_ok():
    line = "[2025-07-03 10:00:01] INFO 192.168.1.10 GET /index.html 200"
    e = parse_line(line)
    assert e is not None
    #assert  isinstance(e, LogEntry)
    assert e.timestamp == datetime(2025, 7, 3, 10, 0, 1)
    assert e.severity == "INFO"
    assert e.src_ip == "192.168.1.10"
    assert e.event_type == "GET"
    assert e.message == "/index.html 200"
    assert e.raw == line


def test_parse_line_failed_login_ok():
    line = "[2025-07-03 10:00:05] WARNING 203.0.113.5 FAILED_LOGIN user=admin\n"
    e = parse_line(line)
    assert e is not None
    #assert isinstance(e, LogEntry)
    assert e.timestamp == datetime(2025, 7, 3, 10, 0, 5)
    assert e.severity == "WARNING"
    assert e.src_ip == "203.0.113.5"
    assert e.event_type == "FAILED_LOGIN"
    assert e.message == "user=admin"
    assert e.raw.endswith("user=admin") and not e.raw.endswith("\n")

def test_parse_line_sql_injection():
    line = "[2025-07-03 10:00:10] ERROR 10.0.0.22 SQL_INJECTION_ATTEMPT user_input=' OR 1=1--"
    e = parse_line(line)
    assert e is not None
    assert e.timestamp == datetime(2025, 7, 3, 10, 0, 10)
    assert e.severity == "ERROR"
    assert e.src_ip == "10.0.0.22"
    assert e.event_type == "SQL_INJECTION_ATTEMPT"
    assert e.message == "user_input=' OR 1=1--"
    assert e.raw.endswith("user_input=' OR 1=1--") and not e.raw.endswith("\n")

def test_parse_line_blank_return():
    e = parse_line("    ")
    assert e is None

def test_parse_line_malformed_return_none():
    bad_line = "2025-07-03 10:00:10 ERROR 10.0.0.22 SQL_INJECTION_ATTEMPT user_input=' OR 1=1--"
    e = parse_line(bad_line)
    assert e is None