import pytest
import pathlib

from cli import cli
from analyzer import validate_logfile_path


def test_cli_validation_file_ok(tmp_path: pathlib.Path):
    p = tmp_path / "sample.log"
    p.write_text("a\nb\n", encoding="utf-8")
    resolved = validate_logfile_path(p)
    assert resolved.exists()
    assert resolved.is_file()

def test_cli_validation_file_not_exist(tmp_path: pathlib.Path):
    p = tmp_path / "none.exe"
    with pytest.raises(FileNotFoundError):
        validate_logfile_path(p)


def test_cli_validation_is_directory(tmp_path: pathlib.Path):
    p = tmp_path
    with pytest.raises(IsADirectoryError):
        validate_logfile_path(p)

def test_cli_success_shows_lines_and_window(tmp_path: pathlib.Path, capsys):
    p = tmp_path / "sample.log"
    p.write_text("line1\nline2\n", encoding="utf-8")
    rc = cli([str(p)])
    captured = capsys.readouterr()

    assert rc == 0
    assert "Opened:" in captured.out
    assert "lines: 2" in captured.out
    assert "window: 60s" in captured.out

def test_cli_custom_window(tmp_path: pathlib.Path, capsys):
    p = tmp_path / "sample.log"
    p.write_text("line1\nline2\n", encoding="utf-8")
    rc = cli([str(p), "--window", "30"])
    captured = capsys.readouterr()

    assert rc == 0
    assert "window: 30s" in captured.out

def test_cli_read_error_is_caught(tmp_path: pathlib.Path, mocker, capsys):
    p = tmp_path / "sample.log"
    p.write_text("ok\n", encoding="utf-8")
    mocker.patch.object(pathlib.Path, "open", side_effect=UnicodeDecodeError("enc", b"", 0, 1, "boom"))
    rc = cli([str(p)])
    captured = capsys.readouterr()

    assert rc == 2
    assert "[ERROR] Could not read file:" in captured.out

