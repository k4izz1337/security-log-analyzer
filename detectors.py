#!/usr/bin/env python3
from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from analyzer import LogEntry

import re
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from collections import defaultdict, deque, Counter


PORT_RE = re.compile(r"\btarget=(\d+)\b")
PATH_RE = re.compile(r"(/(?:[\w\.-]+/)*[\w\.-]+)")

SQLI_PATTERNS = [re.compile(p, re.IGNORECASE) for p in [
    r"\bOR\s+1=1\b",
    r"\bUNION\s+SELECT\b",
    r"--", r";--",
    r"' ?or ?'1'='1",
]]

SENSITIVE_PATHS = [
    "/etc/passwd", "/etc/shadow",
    "/root/.bashrc", "/root/.ssh/authorized_keys",
    "/var/log/auth.log",
]


class Detector(ABC):
    """Abstract base class for streaming security detectors.

    Responsibilities:
      - keeps an incidents buffer (`_incidents`)
      - `feed(e)`: process a single LogEntry (must be implemented by subclasses)
      - `results()`: return a copy of all collected incidents
      - `reset()`: clear incidents (subclasses should clear their state too)

    Contract:
      - Subclasses must implement `feed`.
      - Subclasses should call `_emit(dict)` to add an incident.
    """

    interested = {"*"}

    def __init__(self) -> None:
        self._incidents: list[dict] = []

    @abstractmethod
    def feed(self, e: LogEntry) -> None:
        raise NotImplementedError

    def results(self) -> list[dict]:
        return list(self._incidents)

    def _emit(self, inc: dict) -> None:
        self._incidents.append(inc)

    def reset(self) -> None:
        self._incidents.clear()



class BruteForceDetector(Detector):
    """Detects brute-force attempts: >= `threshold` FAILED_LOGINs from the same IP
    within a sliding window of `window_sec` seconds.

    Window semantics:
      - We prune timestamps strictly older than (now - window_sec), i.e. window is
        [now - window_sec, now].

    Emits:
      {
        "rule": "BruteForce:RepeatedFailedLogins",
        "source_ip": str,
        "start": datetime,   # first attempt in the current window
        "end": datetime,     # current event time
        "attempts_in_window": int,
        "window_seconds": int
      }

    Debounce:
      - After emitting, the per-IP window is cleared to avoid duplicate alerts
        for the same burst.
    """

    interested = {"FAILED_LOGIN"}

    def __init__(self, window_sec: int = 60, threshold: int = 3) -> None:
        super().__init__()
        self._window_sec: int = window_sec
        self._threshold: int = threshold
        self._window_by_ip: defaultdict[str, deque[datetime]] = defaultdict(deque)

    def reset(self) -> None:
        super().reset()
        self._window_by_ip.clear()

    @property
    def window_sec(self) -> int:
        return self._window_sec

    @property
    def threshold(self) -> int:
        return self._threshold

    def feed(self, event: LogEntry) -> None:
        if event.event_type != "FAILED_LOGIN":
            return

        sliding_window: deque[datetime] = self._window_by_ip[event.src_ip]
        sliding_window.append(event.timestamp)

        cutoff = event.timestamp - timedelta(seconds=self._window_sec)
        while sliding_window and sliding_window[0] < cutoff:
            sliding_window.popleft()
        if len(sliding_window) >= self._threshold:
            self._emit({
                "rule": "BruteForce:RepeatedFailedLogins",
                "source_ip": event.src_ip,
                "start": sliding_window[0],
                "end": event.timestamp,
                "attempts_in_window": len(sliding_window),
                "window_seconds": self._window_sec,
            })
            sliding_window.clear()

class PortScanDetector(Detector):
    """Detects port scans: same source IP touching >= `min_unique_ports`
    distinct destination ports within `window_sec` seconds.

    State per IP:
      - `_window_by_ip[ip]`: deque[(timestamp, port)]  # sliding window
      - `_count_by_ip[ip]`: Counter[port]              # counts per port in window

    Emits:
      {
        "rule": "Recon:PortScan",
        "source_ip": str,
        "start": datetime,   # oldest event still in the window
        "end": datetime,     # current event time
        "unique_ports": list[int],
        "window_seconds": int
      }

    Notes:
      - We prune entries where ts < (now - window_sec).
      - After emitting, we clear state for that IP (simple debounce).
    """

    interested = {"PORT_SCAN_ATTEMPT"}

    def __init__(self, window_sec: int = 60, min_unique_ports: int = 3) -> None:
        super().__init__()
        self._window_sec: int = window_sec
        self._min_unique_ports: int = min_unique_ports
        self._window_by_ip: defaultdict[str, deque[tuple[datetime, int]]] = defaultdict(deque)
        self._count_by_ip: defaultdict[str, Counter[int]] = defaultdict(Counter)

    def reset(self) -> None:
        super().reset()
        self._window_by_ip.clear()
        self._count_by_ip.clear()


    @property
    def window_sec(self) -> int:
        return self._window_sec

    @property
    def min_unique_ports(self) -> int:
        return self._min_unique_ports

    def feed(self, event: LogEntry) -> None:
        if event.event_type != "PORT_SCAN_ATTEMPT":
            return

        m = PORT_RE.search(event.message)
        if m is None:
            return
        port = int(m.group(1))

        sliding_window: deque[tuple[datetime, int]] = self._window_by_ip[event.src_ip]
        port_counter: Counter[int] = self._count_by_ip[event.src_ip]

        sliding_window.append((event.timestamp, port))
        port_counter[port] += 1

        cutoff = event.timestamp - timedelta(seconds=self._window_sec)
        while sliding_window and sliding_window[0][0] < cutoff:
            old_timestamp ,old_port = sliding_window.popleft()
            port_counter[old_port] -= 1
            if port_counter[old_port] == 0:
                del port_counter[old_port]

        if len(port_counter) >= self._min_unique_ports:
            self._emit({
                "rule": "Recon:PortScan",
                "source_ip": event.src_ip,
                "start": sliding_window[0][0],
                "end": event.timestamp,
                "unique_ports": sorted(port_counter.keys()),
                "unique_count": len(port_counter),
                "window_seconds": self._window_sec,
            })
            sliding_window.clear()
            port_counter.clear()



class SQLInjectionDetector(Detector):
    """Flags SQL injection attempts.

    Triggers:
      - Direct event type: `SQL_INJECTION_ATTEMPT`
      - OR message matches common SQLi payload patterns (case-insensitive),
        e.g. `OR 1=1`, `UNION SELECT`, `;--`, `' or '1'='1`.

    Emits:
      {
        "rule": "Injection:SQLi",
        "source_ip": str,
        "at": datetime,
        "snippet": str  # first ~120 chars of message
      }
    """

    interested = {"SQL_INJECTION_ATTEMPT"}

    def feed(self, event: LogEntry) -> None:
        if event.event_type == "SQL_INJECTION_ATTEMPT":
            self._emit({
                "rule": "Injection:SQLi",
                "source_ip": event.src_ip,
                "at": event.timestamp,
                "snippet": (event.message or "")[:120],
            })
            return

        msg = event.message or ""
        if any(p.search(msg) for p in SQLI_PATTERNS):
            self._emit({
                "rule": "Injection:SQLi",
                "source_ip": event.src_ip,
                "at": event.timestamp,
                "snippet": msg[:120],
            })

class UnusualAccessDetector(Detector):
    """Flags access to sensitive files/paths.

    Triggers:
      - Direct event type: `UNUSUAL_ACCESS`
      - OR message contains known sensitive paths (e.g., `/etc/passwd`,
        `/root/.bashrc`, `/var/log/auth.log`).

    Emits:
      {
        "rule": "Unusual:SensitivePath",
        "source_ip": str,
        "at": datetime,
        "path": str | None
      }
    """

    interested = {"UNUSUAL_ACCESS"}

    def feed(self, event: LogEntry) -> None:
        msg = event.message or ""

        if event.event_type == "UNUSUAL_ACCESS":
            path = msg.strip() or None
            self._emit({
                "rule": "Unusual:SensitivePath",
                "source_ip": event.src_ip,
                "at": event.timestamp,
                "path": path,
            })
            return

        if any(p in msg for p in SENSITIVE_PATHS):
            m = PATH_RE.search(msg)
            path = m.group(1) if m else None
            self._emit({
                "rule": "Unusual:SensitivePath",
                "source_ip": event.src_ip,
                "at": event.timestamp,
                "path": path,
            })