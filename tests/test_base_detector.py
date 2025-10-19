import pytest
from datetime import datetime
from analyzer import LogEntry
from detectors import Detector

def mk_entry():
    return LogEntry(
        timestamp=datetime(2025,7,3,10,0,0),
        severity="INFO",
        src_ip="1.2.3.4",
        event_type="X",
        message="",
        raw="",
    )

def test_detector_is_abstract():
    with pytest.raises(TypeError):
        Detector()

def test_results_is_copy_and_reset_works():
    class _Mini(Detector):
        def feed(self, e: LogEntry) -> None:
            self._emit({"ok": True, "ts": e.timestamp})

    d = _Mini()
    d.feed(mk_entry())

    r1 = d.results()
    assert len(r1) == 1 and r1[0]["ok"] is True

    # modifying the copied list does not affect the detector state
    r1.append({"ok": False})
    r2 = d.results()
    assert len(r2) == 1 # still one

    # reset clears incidents
    d.reset()
    assert d.results() == []
