import pathlib
from analyzer import iter_entries, LogEntry


def test_iter_entries_yields_only_valid(tmp_path: pathlib.Path):
    p = tmp_path / "log.txt"
    p.write_text( "[2025-07-03 10:00:01] INFO 192.168.1.10 GET /index.html 200\n"
        "   \n"                              # empty line
        "not a valid line at all\n"          # broken
        "[2025-07-03 10:00:05] WARNING 203.0.113.5 FAILED_LOGIN user=admin\n",
        encoding="utf-8",
    )

    items = list(iter_entries(p))
    assert len(items) == 2
    assert all(isinstance(x, LogEntry) for x in items)
    assert items[0].event_type == "GET"
    assert items[1].src_ip == "203.0.113.5"

def test_iter_entries_empty_file(tmp_path: pathlib.Path):
    p = tmp_path / "empty.txt"
    p.touch()
    assert list(iter_entries(p)) == []

def test_iter_entries_handles_newlines(tmp_path: pathlib.Path):
    p = tmp_path / "log.txt"
    p.write_text("[2025-07-03 10:00:01] INFO 192.168.1.10 GET /a 200\r\n"
        "[2025-07-03 10:00:02] WARNING 203.0.113.5 FAILED_LOGIN user=admin\n",
        encoding="utf-8",
        newline="")
    items = list(iter_entries(p))
    assert len(items) == 2
