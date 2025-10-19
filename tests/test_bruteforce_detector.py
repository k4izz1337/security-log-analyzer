from datetime import datetime, timedelta


from analyzer import LogEntry
from detectors import BruteForceDetector

def mk(ts, ip, etype="FAILED_LOGIN", msg=""):
    return LogEntry(
        timestamp=ts,
        severity="WARNING",
        src_ip=ip,
        event_type=etype,
        message=msg,
        raw="",
    )

def test_three_attempts_within_window():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = BruteForceDetector(window_sec=60, threshold=3)

    det.feed(mk(base + timedelta(seconds=1), "1.1.1.1"))
    det.feed(mk(base + timedelta(seconds=2), "1.1.1.1"))
    det.feed(mk(base + timedelta(seconds=3), "1.1.1.1"))

    incs = det.results()
    assert len(incs) == 1
    inc = incs[0]
    assert inc["source_ip"] == "1.1.1.1"
    assert inc["start"] == base + timedelta(seconds=1)
    assert inc["end"]   == base + timedelta(seconds=3)
    assert inc["attempts_in_window"] == 3
    assert inc["window_seconds"] == 60

def test_no_incident_outside_window():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = BruteForceDetector(window_sec=60, threshold=3)

    det.feed(mk(base + timedelta(seconds=0),   "2.2.2.2"))
    det.feed(mk(base + timedelta(seconds=61),  "2.2.2.2"))
    det.feed(mk(base + timedelta(seconds=122), "2.2.2.2"))

    assert det.results() == []

def test_counts_per_ip_separately():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = BruteForceDetector(window_sec=60, threshold=3)

    # IP A
    det.feed(mk(base + timedelta(seconds=1), "3.3.3.3"))
    det.feed(mk(base + timedelta(seconds=2), "3.3.3.3"))
    det.feed(mk(base + timedelta(seconds=3), "3.3.3.3"))
    # IP B
    det.feed(mk(base + timedelta(seconds=1), "4.4.4.4"))
    det.feed(mk(base + timedelta(seconds=2), "4.4.4.4"))
    det.feed(mk(base + timedelta(seconds=3), "4.4.4.4"))

    incs = det.results()
    ips = {i["source_ip"] for i in incs}
    assert len(incs) == 2
    assert ips == {"3.3.3.3", "4.4.4.4"}

def test_window_boundary_is_inclusive():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = BruteForceDetector(window_sec=60, threshold=3)

    det.feed(mk(base + timedelta(seconds=0),  "5.5.5.5"))
    det.feed(mk(base + timedelta(seconds=59), "5.5.5.5"))
    det.feed(mk(base + timedelta(seconds=60), "5.5.5.5"))

    incs = det.results()
    assert len(incs) == 1
    assert incs[0]["start"] == base + timedelta(seconds=0)
    assert incs[0]["end"]   == base + timedelta(seconds=60)

def test_debounce_after_emit():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = BruteForceDetector(window_sec=60, threshold=3)

    # Claster 1 → incident
    for s in (1, 2, 3):
        det.feed(mk(base + timedelta(seconds=s), "6.6.6.6"))
    # Another attempt after an alert does not immediately result in a second incident
    det.feed(mk(base + timedelta(seconds=4), "6.6.6.6"))

    incs = det.results()
    assert len(incs) == 1
    assert incs[0]["source_ip"] == "6.6.6.6"

def test_ignores_other_event_types():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = BruteForceDetector(window_sec=60, threshold=3)

    # Non-FAILED_LOGIN events are ignored
    det.feed(mk(base + timedelta(seconds=1), "7.7.7.7", etype="GET"))
    det.feed(mk(base + timedelta(seconds=2), "7.7.7.7", etype="POST"))
    assert det.results() == []

    # Now correct 3 attempts → incident
    det.feed(mk(base + timedelta(seconds=3), "7.7.7.7"))
    det.feed(mk(base + timedelta(seconds=4), "7.7.7.7"))
    det.feed(mk(base + timedelta(seconds=5), "7.7.7.7"))

    assert len(det.results()) == 1

def test_reset_clears_state_and_incidents():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = BruteForceDetector(window_sec=60, threshold=3)

    for s in (1, 2, 3):
        det.feed(mk(base + timedelta(seconds=s), "8.8.8.8"))
    assert len(det.results()) == 1

    det.reset()
    assert det.results() == []

    # After, reset we collect a new window from scratch
    for s in (10, 11, 12):
        det.feed(mk(base + timedelta(seconds=s), "8.8.8.8"))
    assert len(det.results()) == 1