#!/usr/bin/env python3
"""
Analyzer: parsing, streaming iterators, and orchestration of detectors.

- parse_line(): robustly parses a single log line into LogEntry (or returns None).
- iter_entries(): lazy iterator over a file (batch processing).
- iter_entries_follow(): tail -f–like iterator for live/append-only files.
- run(): runs all detectors over a file once and returns a flat list of incidents.
- run_streaming(): feeds detectors as new lines arrive and emits incidents on the fly.
"""

import re
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Iterator, Callable

# detectors live in a separate module
from detectors import (
    BruteForceDetector,
    PortScanDetector,
    SQLInjectionDetector,
    UnusualAccessDetector,
)


# --------------------------- Data model & parsing ---------------------------

@dataclass
class LogEntry:
    timestamp: datetime
    severity: str
    src_ip: str
    event_type: str
    message: str
    raw: str


# Example format:
# [2025-07-03 10:00:01] INFO 192.168.1.10 GET /index.html 200
LOG_RE = re.compile(
    r"^\[(?P<ts>[^]]+)\]\s+"
    r"(?P<sev>[A-Z]+)\s+"
    r"(?P<ip>[0-9a-fA-F\.:]+)\s+"
    r"(?P<etype>\S+)\s*"
    r"(?P<rest>.*)$"
)

# --- at the top of analyzer.py (with imports) ---
import os
import pathlib

def _open_shared_read(path: pathlib.Path):
    """Open file for reading while allowing other processes to write (Windows-safe)."""
    if os.name != "nt":
        return path.open("r", encoding="utf-8", newline="")
    # Windows: open with FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    import msvcrt
    import ctypes
    from ctypes import wintypes

    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80

    CreateFileW = ctypes.windll.kernel32.CreateFileW
    CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
    ]
    CreateFileW.restype = wintypes.HANDLE

    handle = CreateFileW(
        str(path),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle == wintypes.HANDLE(-1).value:
        raise OSError(f"Could not open file with shared read: {path}")
    fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    return os.fdopen(fd, "r", encoding="utf-8", newline="")



def parse_line(line: str) -> Optional[LogEntry]:
    """Parse a single log line.

    Expected format:
        [YYYY-MM-DD HH:MM:SS] SEVERITY SRC_IP EVENT_TYPE MESSAGE...

    Returns:
        LogEntry if the line matches, otherwise None.
    """
    s = line.strip()
    if not s:
        return None
    m = LOG_RE.match(s)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%Y-%m-%d %H:%M:%S")
    return LogEntry(
        timestamp=ts,
        severity=m["sev"],
        src_ip=m["ip"],
        event_type=m["etype"],
        message=m["rest"],
        raw=line.rstrip("\n"),
    )


def iter_entries(datapath: pathlib.Path) -> Iterator[LogEntry]:
    """Stream-parse the log file and yield valid LogEntry objects lazily."""
    with _open_shared_read(datapath) as f:
        for line in f:
            e = parse_line(line)
            if e is not None:
                yield e


# ------------------------------ Path validation -----------------------------

def validate_logfile_path(path: pathlib.Path) -> pathlib.Path:
    """Normalize and validate a path pointing to a readable regular file.

    Expands user home (``~``), verifies the path exists and is a file,
    and returns the absolute, resolved path.

    Args:
        path: Candidate path to the log file.

    Returns:
        The resolved absolute path.

    Raises:
        FileNotFoundError: If the path does not exist.
        IsADirectoryError: If the path exists but is not a regular file.
    """
    path = pathlib.Path(path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Path: {path} does not exist")
    if not path.is_file():
        raise IsADirectoryError(f"Path: {path} is not a file")
    return path.resolve()


# ------------------------------ Batch orchestration -------------------------

def run(datapath: pathlib.Path, window: int) -> list[dict]:
    """Run all detectors on the given log file and return a flat incident list.

    Iterates the file lazily (streaming) and feeds each parsed LogEntry to
    all configured detectors. When done, collects and returns all emitted
    incidents as a single list.

    Args:
        datapath: Resolved path to the log file to analyze.
        window: Sliding window size in seconds (used by windowed detectors).

    Returns:
        A list of incident dictionaries emitted by all detectors.
    """
    detectors = [
        BruteForceDetector(window_sec=window, threshold=3),
        PortScanDetector(window_sec=window, min_unique_ports=3),
        SQLInjectionDetector(),
        UnusualAccessDetector(),
    ]

    # 1) Feed every detector with each parsed entry (streaming).
    for e in iter_entries(datapath):
        for d in detectors:
            d.feed(e)

    # 2) Collect incidents from all detectors into a single list.
    incidents = [inc for d in detectors for inc in d.results()]
    return incidents


# --------------------------- Live / tail-like support -----------------------

def iter_entries_follow(datapath: pathlib.Path, poll_sec: float = 0.25, start_at_end: bool = True) -> Iterator[LogEntry]:
    """Follow a growing log file and yield parsed entries as they appear (tail -f).

    Args:
        datapath: Path to the log file to follow.
        poll_sec: Sleep interval when EOF is reached.
        start_at_end: If True, start reading from the current end of file.

    Notes:
        - Handles simple rotation/truncation: if file shrinks, re-opens from the start.
        - Yields only successfully parsed LogEntry objects; malformed/empty lines are ignored.
    """
    path = pathlib.Path(datapath)
    with _open_shared_read(path) as f:
        if start_at_end:
            f.seek(0, os.SEEK_END)
        while True:
            pos = f.tell()
            line = f.readline()
            if not line:
                # EOF: wait a bit, and handle potential rotation/truncation
                time.sleep(poll_sec)
                try:
                    st = path.stat()
                    if st.st_size < pos:
                        # truncated/rotated — reopen from start
                        f.close()
                        f = _open_shared_read(path)
                        if start_at_end:
                            f.seek(0, os.SEEK_END)
                except FileNotFoundError:
                    time.sleep(poll_sec)
                continue
            e = parse_line(line)
            if e is not None:
                yield e



def run_streaming(
    datapath: pathlib.Path,
    window: int,
    *,
    follow: bool = True,
    on_incident: Optional[Callable[[dict], None]] = None,
    poll_sec: float = 0.25,
    start_at_end: bool = True,
    max_incidents: Optional[int] = None,
) -> None:
    """Process the log in streaming mode and emit incidents as they occur.

    Args:
        datapath: Log file path.
        window: Sliding window (seconds) for window-based detectors.
        follow: If True, follow the file (tail -f). If False, read it once.
        on_incident: Optional callback(incident_dict) called for each new incident.
                     If None, incidents are printed to stdout immediately.
        poll_sec: Polling interval for follow mode.
        start_at_end: In follow mode, start from the end of file (tail behavior).
        max_incidents: If set, stop after emitting N incidents (handy for tests).

    Returns:
        None. (Side effects: prints incidents or calls on_incident for each one.)
    """
    detectors = [
        BruteForceDetector(window_sec=window, threshold=3),
        PortScanDetector(window_sec=window, min_unique_ports=3),
        SQLInjectionDetector(),
        UnusualAccessDetector(),
    ]
    # Track how many incidents were already observed per detector
    offsets = [0 for _ in detectors]
    emitted = 0

    it = (
        iter_entries_follow(datapath, poll_sec=poll_sec, start_at_end=start_at_end)
        if follow else
        iter_entries(datapath)
    )

    for e in it:
        for idx, d in enumerate(detectors):
            d.feed(e)
            incs = d.results()
            new_incs = incs[offsets[idx]:]
            if not new_incs:
                continue
            offsets[idx] = len(incs)
            for inc in new_incs:
                if on_incident is not None:
                    on_incident(inc)
                else:
                    # default: print formatted line immediately
                    print(_format_incident_line(inc), flush=True)
                emitted += 1
                if max_incidents is not None and emitted >= max_incidents:
                    return


# ------------------------------- Formatting ---------------------------------

def _format_datetime(dt) -> str:
    return dt.isoformat(sep=" ") if hasattr(dt, "isoformat") else str(dt)


def _format_incident_line(inc: dict) -> str:
    rule = inc.get("rule", "?")
    ip = inc.get("source_ip", "?")
    if "at" in inc:
        when = _format_datetime(inc["at"])
        extra = inc.get("path") or inc.get("snippet") or ""
        return f"- {rule} | src={ip} | at={when} | {extra}"
    start = _format_datetime(inc.get("start"))
    end = _format_datetime(inc.get("end"))
    if "attempts_in_window" in inc:
        extra = f"attempts={inc['attempts_in_window']}"
    elif "unique_ports" in inc:
        extra = f"ports={inc['unique_ports']}"
    else:
        extra = ""
    return f"- {rule} | src={ip} | {start} — {end} | {extra}"


# ------------------------------ Script entry --------------------------------

if __name__ == "__main__":
    # Simple manual smoke-test hook (not used by CLI)
    print("Analyzer module loaded. Run via cli.py for full functionality.")
