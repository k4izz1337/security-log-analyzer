from datetime import datetime, timedelta
from analyzer import LogEntry
from detectors import PortScanDetector

def mk(ts, ip, msg):
    return LogEntry(
        timestamp=ts,
        severity="WARNING",
        src_ip=ip,
        event_type="PORT_SCAN_ATTEMPT",
        message=msg,           # e.g. "target=22"
        raw=""
    )

def test_portscan_detects_three_unique_ports_within_window():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = PortScanDetector(window_sec=60, min_unique_ports=3)

    det.feed(mk(base + timedelta(seconds=1),  "2.2.2.2", "target=22"))
    det.feed(mk(base + timedelta(seconds=2),  "2.2.2.2", "target=80"))
    det.feed(mk(base + timedelta(seconds=3),  "2.2.2.2", "target=443"))

    incidents = det.results()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["source_ip"] == "2.2.2.2"
    assert inc["start"] == base + timedelta(seconds=1)
    assert inc["end"]   == base + timedelta(seconds=3)
    assert "rule" in inc
    assert inc["window_seconds"] == 60

def test_portscan_repeated_same_port_is_not_counted_as_unique():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = PortScanDetector(window_sec=60, min_unique_ports=3)

    det.feed(mk(base + timedelta(seconds=1), "3.3.3.3", "target=22"))
    det.feed(mk(base + timedelta(seconds=2), "3.3.3.3", "target=22"))  # repeat of the same port
    det.feed(mk(base + timedelta(seconds=3), "3.3.3.3", "target=80"))

    incidents = det.results()
    # we only have 2 unique ports (22, 80) < 3 -> no incident
    assert incidents == []

def test_portscan_counts_per_ip_separately():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = PortScanDetector(window_sec=60, min_unique_ports=3)

    # IP A
    det.feed(mk(base + timedelta(seconds=1), "4.4.4.4", "target=22"))
    det.feed(mk(base + timedelta(seconds=2), "4.4.4.4", "target=80"))
    det.feed(mk(base + timedelta(seconds=3), "4.4.4.4", "target=443"))
    # IP B
    det.feed(mk(base + timedelta(seconds=1), "5.5.5.5", "target=20"))
    det.feed(mk(base + timedelta(seconds=2), "5.5.5.5", "target=21"))
    det.feed(mk(base + timedelta(seconds=3), "5.5.5.5", "target=25"))

    incidents = det.results()
    ips = {i["source_ip"] for i in incidents}
    assert len(incidents) == 2
    assert ips == {"4.4.4.4", "5.5.5.5"}

def test_portscan_window_boundary_is_inclusive():
    """The event exactly 'window_sec' back stays in the window (we use the < cutoff condition)."""
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = PortScanDetector(window_sec=60, min_unique_ports=3)

    # First port exactly 60 s before the last one
    det.feed(mk(base + timedelta(seconds=0),  "6.6.6.6", "target=22"))
    det.feed(mk(base + timedelta(seconds=59), "6.6.6.6", "target=80"))
    det.feed(mk(base + timedelta(seconds=60), "6.6.6.6", "target=443"))

    incidents = det.results()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["source_ip"] == "6.6.6.6"
    assert inc["start"] == base + timedelta(seconds=0)
    assert inc["end"]   == base + timedelta(seconds=60)

def test_portscan_debounce_after_emit():
    """After emit (state is cleared per IP) the next cluster must accumulate again."""
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = PortScanDetector(window_sec=60, min_unique_ports=3)

    # Cluster 1 → incident
    det.feed(mk(base + timedelta(seconds=1), "7.7.7.7", "target=22"))
    det.feed(mk(base + timedelta(seconds=2), "7.7.7.7", "target=80"))
    det.feed(mk(base + timedelta(seconds=3), "7.7.7.7", "target=443"))

    # After emit the detector clears state for this IP → this single event does not create an incident
    det.feed(mk(base + timedelta(seconds=10), "7.7.7.7", "target=25"))

    # Cluster 2 → second incident
    det.feed(mk(base + timedelta(seconds=11), "7.7.7.7", "target=110"))
    det.feed(mk(base + timedelta(seconds=12), "7.7.7.7", "target=1433"))

    incidents = det.results()
    assert len(incidents) == 2
    assert incidents[0]["source_ip"] == "7.7.7.7"
    assert incidents[1]["source_ip"] == "7.7.7.7"

def test_portscan_reset_clears_state():
    base = datetime(2025, 7, 3, 10, 0, 0)
    det = PortScanDetector(window_sec=60, min_unique_ports=3)

    det.feed(mk(base + timedelta(seconds=1), "8.8.8.8", "target=22"))
    det.feed(mk(base + timedelta(seconds=2), "8.8.8.8", "target=80"))
    det.feed(mk(base + timedelta(seconds=3), "8.8.8.8", "target=443"))

    assert len(det.results()) == 1  # there was an incident

    det.reset()  # clears incidents and per-IP windows
    assert det.results() == []

    # New cluster after reset produces an incident again
    det.feed(mk(base + timedelta(seconds=10), "8.8.8.8", "target=20"))
    det.feed(mk(base + timedelta(seconds=11), "8.8.8.8", "target=21"))
    det.feed(mk(base + timedelta(seconds=12), "8.8.8.8", "target=25"))

    assert len(det.results()) == 1
