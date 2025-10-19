from __future__ import annotations

from pathlib import Path
import json

import cli as cli_mod
from analyzer import run

INTEGRATION_LOG = """\
[2025-07-03 10:00:01] WARNING 1.1.1.1 FAILED_LOGIN user=admin
[2025-07-03 10:00:02] WARNING 1.1.1.1 FAILED_LOGIN user=admin
[2025-07-03 10:00:03] WARNING 1.1.1.1 FAILED_LOGIN user=admin
[2025-07-03 10:00:04] WARNING 2.2.2.2 PORT_SCAN_ATTEMPT target=22
[2025-07-03 10:00:05] WARNING 2.2.2.2 PORT_SCAN_ATTEMPT target=80
[2025-07-03 10:00:06] WARNING 2.2.2.2 PORT_SCAN_ATTEMPT target=443
[2025-07-03 10:00:07] ERROR   3.3.3.3 SQL_INJECTION_ATTEMPT user_input=' OR 1=1--
[2025-07-03 10:00:08] ERROR   4.4.4.4 UNUSUAL_ACCESS /etc/passwd
"""

def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "mini.log"
    p.write_text(text, encoding="utf-8", newline="\n")
    return p

def test_run_collects_all_detectors(tmp_path: Path):
    p = _write(tmp_path, INTEGRATION_LOG)
    incs = run(p, window=60)
    assert len(incs) == 4
    by_rule = {i["rule"] for i in incs}
    assert "BruteForce:RepeatedFailedLogins" in by_rule
    assert "Recon:PortScan" in by_rule
    assert "Injection:SQLi" in by_rule
    assert "Unusual:SensitivePath" in by_rule

def test_cli_json_and_fail_on_find(tmp_path: Path):
    p = _write(tmp_path, INTEGRATION_LOG)
    # JSON to file
    out_file = tmp_path / "report.json"
    rc = cli_mod.cli([str(p), "--window", "60", "--format", "json", "--out", str(out_file)])
    assert rc == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert isinstance(payload, list) and len(payload) == 4
    # non-zero exit when incidents present
    rc2 = cli_mod.cli([str(p), "--window", "60", "--fail-on-find"])
    assert rc2 == 3

def test_cli_no_incidents_text_mode(tmp_path: Path, capsys):
    benign = """\
[2025-07-03 10:00:01] INFO  10.0.0.1 GET /index.html 200
[2025-07-03 10:00:02] INFO  10.0.0.2 GET /about.html 200
"""
    p = _write(tmp_path, benign)
    rc = cli_mod.cli([str(p), "--window", "60"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[INFO] No incidents detected." in out
