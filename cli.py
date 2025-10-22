#!/usr/bin/env python3
import argparse
import json
import pathlib
import time
from time import sleep

from analyzer import validate_logfile_path, run


def _json_default(o):
    """Helper for json.dumps: convert datetimes/Paths to strings."""
    if hasattr(o, "isoformat"):
        return o.isoformat(sep=" ")
    return str(o)

def _format_datetime(datetime_value) -> str:
    return datetime_value.isoformat(sep=" ") if hasattr(datetime_value, "isoformat") else str(datetime_value)

def print_report(incidents: list[dict]) -> None:
    """Pretty-print incidents to the console.

    - Point-in-time incidents (SQLi / UnusualAccess) show `at=...`.
    - Window-based incidents (BruteForce / PortScan) show `start — end` and extras.
    """

    if not incidents:
        print("[INFO] No incidents detected.")
        return

    print(f"[INFO] Incidents: {len(incidents)}")
    for inc in incidents:
        rule = inc.get("rule", "?")
        ip = inc.get("source_ip", "?")
        if "at" in inc:
            when = _format_datetime(inc["at"])
            extra = inc.get("path") or inc.get("snippet") or ""
            print(f"- {rule} | src={ip} | at={when} | {extra}")
        else:
            start = _format_datetime(inc.get("start"))
            end = _format_datetime(inc.get("end"))
            if "attempts_in_window" in inc:
                extra = f"attempts={inc['attempts_in_window']}"
            elif "unique_ports" in inc:
                extra = f"ports={inc['unique_ports']}"
            else:
                extra = ""
            print(f"- {rule} | src={ip} | {start} — {end} | {extra}")



def cli(argv: list[str] | None = None) -> int:
    """Command-line interface for the log analyzer.

    Args:
        argv: Optional list of CLI arguments (for testing). If None, uses sys.argv.

    Returns:
        int: exit code (0 ok, 1 invalid path, 2 read error, 3 incidents found with --fail-on-find)
    """
    parser = argparse.ArgumentParser(description="Simple Log Application")
    parser.add_argument("datapath", type=pathlib.Path, help="Path to the log file")
    parser.add_argument("--window", type=int, default=60, help="Window size (s)")
    # minimalistyczne, a przydatne w praktyce:
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Report format")
    parser.add_argument("--out", type=pathlib.Path, help="Write report to a file instead of stdout")
    parser.add_argument("--fail-on-find", action="store_true",
                        help="Exit with code 3 if any incidents are detected (useful in CI)")
    parser.add_argument("--follow", action="store_true",
                        help="Follow the file and print incidents live (tail -f)")
    parser.add_argument("--start-at-beginning", action="store_true",
                        help="In --follow, start reading from beginning instead of end")

    args = parser.parse_args(argv)

    # Validate path early
    try:
        datapath = validate_logfile_path(args.datapath)
    except (FileNotFoundError, IsADirectoryError) as e:
        print(f"[ERROR] {e}")
        return 1

    # Count lines (quick sanity check & UX)
    lines: int = 0
    try:
        with datapath.open("r", encoding="utf-8") as f:
            for lines, _ in enumerate(f, 1):
                pass
    except (OSError, UnicodeDecodeError) as e:
        print(f"[ERROR] Could not read file: {e}")
        return 2

    print(f"[OK] Opened: {datapath} | lines: {lines} | window: {args.window}s")

    if args.follow:
        print("[INFO] Live mode: following the file and printing incidents as they happen.")
        # dla czytelności w trybie live ignorujemy --out text; jeśli chcesz NDJSON, łatwo dodać
        from analyzer import run_streaming
        run_streaming(
            datapath,
            args.window,
            follow=True,
            start_at_end=not args.start_at_beginning,
        )
        return 0

    # Analyze
    incidents = run(datapath, args.window)

    # Render
    if args.format == "json":
        payload = json.dumps(incidents, ensure_ascii=False, indent=2, default=_json_default)
        if args.out:
            args.out.write_text(payload, encoding="utf-8")
            print(f"[INFO] Wrote JSON report: {args.out}")
        else:
            print(payload)
    else:
        if args.out:
            # prosty redirect: generujemy tekst do bufora i zapisujemy
            from io import StringIO
            buf = StringIO()
            if not incidents:
                buf.write("[INFO] No incidents detected.\n")
            else:
                buf.write(f"[INFO] Incidents: {len(incidents)}\n")
                for inc in incidents:
                    rule = inc.get("rule", "?")
                    ip   = inc.get("source_ip", "?")
                    if "at" in inc:
                        when = _format_datetime(inc["at"])
                        extra = inc.get("path") or inc.get("snippet") or ""
                        buf.write(f"- {rule} | src={ip} | at={when} | {extra}\n")
                    else:
                        start = _format_datetime(inc.get("start"))
                        end   = _format_datetime(inc.get("end"))
                        if "attempts_in_window" in inc:
                            extra = f"attempts={inc['attempts_in_window']}"
                        elif "unique_ports" in inc:
                            extra = f"ports={inc['unique_ports']}"
                        else:
                            extra = ""
                        buf.write(f"- {rule} | src={ip} | {start} — {end} | {extra}\n")
            args.out.write_text(buf.getvalue(), encoding="utf-8")
            print(f"[INFO] Wrote text report: {args.out}")
        else:
            print_report(incidents)

    # Optional non-zero exit when incidents found (useful for CI)
    if args.fail_on_find and incidents:
        return 3
    return 0

if __name__ == "__main__":
    raise SystemExit(cli())
