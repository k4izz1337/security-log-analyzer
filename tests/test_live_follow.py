from __future__ import annotations

from pathlib import Path
from datetime import datetime, timedelta
import threading
import time

from analyzer import run_streaming

BASE = datetime(2025, 7, 3, 10, 0, 0)

LINES = [
    "[2025-07-03 10:00:01] WARNING 1.1.1.1 FAILED_LOGIN user=admin\n",
    "[2025-07-03 10:00:02] WARNING 1.1.1.1 FAILED_LOGIN user=admin\n",
    "[2025-07-03 10:00:03] WARNING 1.1.1.1 FAILED_LOGIN user=admin\n",
]

def test_run_streaming_emits_incidents_on_append(tmp_path: Path):
    log = tmp_path / "live.log"
    log.write_text("", encoding="utf-8")

    collected: list[dict] = []

    def producer():
        # doklejamy linie co 50ms
        for line in LINES:
            with log.open("a", encoding="utf-8", newline="") as f:
                f.write(line)
                f.flush()
            time.sleep(0.05)

    t = threading.Thread(target=producer, daemon=True)
    t.start()

    # zatrzymaj po 1 incydencie (3x FAILED_LOGIN w 60s)
    run_streaming(
        log,
        window=60,
        follow=True,
        start_at_end=False,      # czytaj od początku (plik jest pusty i będzie rósł)
        max_incidents=1,         # zakończ po pierwszym incydencie
        on_incident=collected.append,
        poll_sec=0.01,           # szybkie pollowanie, by test był żwawy
    )

    assert len(collected) == 1
    inc = collected[0]
    assert inc["rule"].startswith("BruteForce")
    assert inc["source_ip"] == "1.1.1.1"
