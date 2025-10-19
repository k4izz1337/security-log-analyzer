#!/usr/bin/env python3
import pathlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Iterator
from detectors import (
    BruteForceDetector, PortScanDetector,
    SQLInjectionDetector, UnusualAccessDetector,
)


@dataclass
class LogEntry:
    timestamp: datetime
    severity: str
    src_ip: str
    event_type: str
    message: str
    raw: str

LOG_RE = re.compile(
    r"^\[(?P<ts>[^]]+)\]\s+(?P<sev>[A-Z]+)\s+(?P<ip>[0-9a-fA-F\.:]+)\s+(?P<etype>\S+)\s*(?P<rest>.*)$"
)


def parse_line(line: str) -> Optional[LogEntry]:
    """Parse a single log line.

    Expected format:
      [YYYY-MM-DD HH:MM:SS] SEVERITY SRC_IP EVENT_TYPE MESSAGE...

    Returns:
      LogEntry or None if the line is empty/malformed.
    """

    s =  line.strip()
    if not s:
        return None
    m = LOG_RE.match(s)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%Y-%m-%d %H:%M:%S")
    return LogEntry(
        timestamp = ts,
        severity = m["sev"],
        src_ip = m["ip"],
        event_type = m["etype"],
        message = m["rest"],
        raw = line.rstrip("\n")
    )


def iter_entries(datapath: pathlib.Path) -> Iterator[LogEntry]:
    """Stream-parse the log file and yield valid LogEntry objects lazily."""

    with datapath.open("r", encoding="utf-8") as f:
        for line in f:
            e = parse_line(line)
            if e is not None:
                yield e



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

if __name__ == '__main__':
    print("Hello, world!")