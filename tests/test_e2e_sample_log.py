from __future__ import annotations

from pathlib import Path
import json

import cli as cli_mod
from analyzer import run

SAMPLE_LOG = """\
[2025-07-03 10:00:01] INFO 192.168.1.10 GET /index.html 200
[2025-07-03 10:00:02] INFO 192.168.1.11 GET /about.html 200
[2025-07-03 10:00:03] INFO 192.168.1.12 GET /contact.html 200
[2025-07-03 10:00:04] INFO 192.168.1.10 POST /data 201
[2025-07-03 10:00:05] WARNING 203.0.113.5 FAILED_LOGIN user=admin
[2025-07-03 10:00:06] WARNING 203.0.113.5 FAILED_LOGIN user=admin
[2025-07-03 10:00:07] WARNING 203.0.113.5 FAILED_LOGIN user=admin
[2025-07-03 10:00:08] INFO 192.168.1.13 GET /products 200
[2025-07-03 10:00:09] INFO 192.168.1.14 GET /services 200
[2025-07-03 10:00:10] ERROR 10.0.0.22 SQL_INJECTION_ATTEMPT user_input=' OR 1=1--
[2025-07-03 10:00:11] INFO 192.168.1.15 GET /blog 200
[2025-07-03 10:00:12] WARNING 203.0.113.6 FAILED_LOGIN user=testuser
[2025-07-03 10:00:13] INFO 192.168.1.10 GET /dashboard 401
[2025-07-03 10:00:14] WARNING 203.0.113.5 FAILED_LOGIN user=admin
[2025-07-03 10:00:15] INFO 192.168.1.16 GET /support 200
[2025-07-03 10:00:16] ERROR 10.0.0.23 UNUSUAL_ACCESS /etc/passwd
[2025-07-03 10:00:17] INFO 192.168.1.17 GET /faq 200
[2025-07-03 10:00:18] WARNING 172.16.0.10 PORT_SCAN_ATTEMPT target=80
[2025-07-03 10:00:19] WARNING 172.16.0.10 PORT_SCAN_ATTEMPT target=443
[2025-07-03 10:00:20] WARNING 172.16.0.10 PORT_SCAN_ATTEMPT target=22
[2025-07-03 10:00:21] INFO 192.168.1.18 GET /privacy 200
[2025-07-03 10:00:22] INFO 192.168.1.19 POST /login 200 user=johndoe
[2025-07-03 10:00:23] INFO 192.168.1.20 GET /api/v1/users 200
[2025-07-03 10:00:24] WARNING 203.0.113.7 FAILED_LOGIN user=root
[2025-07-03 10:00:25] WARNING 203.0.113.7 FAILED_LOGIN user=root
[2025-07-03 10:00:26] INFO 192.168.1.21 GET /admin/panel 403
[2025-07-03 10:00:27] ERROR 10.0.0.24 SQL_INJECTION_ATTEMPT user_input=' UNION SELECT NULL,NULL--
[2025-07-03 10:00:28] INFO 192.168.1.22 GET /images/logo.png 200
[2025-07-03 10:00:29] WARNING 172.16.0.11 PORT_SCAN_ATTEMPT target=23
[2025-07-03 10:00:30] WARNING 172.16.0.11 PORT_SCAN_ATTEMPT target=21
[2025-07-03 10:00:31] INFO 192.168.1.23 GET /downloads 200
[2025-07-03 10:00:32] ERROR 10.0.0.25 UNUSUAL_ACCESS /var/log/auth.log
[2025-07-03 10:00:33] WARNING 203.0.113.8 FAILED_LOGIN user=guest
[2025-07-03 10:00:34] WARNING 203.0.113.8 FAILED_LOGIN user=guest
[2025-07-03 10:00:35] WARNING 203.0.113.8 FAILED_LOGIN user=guest
[2025-07-03 10:00:36] INFO 192.168.1.24 GET /status 200
[2025-07-03 10:00:37] INFO 192.168.1.25 GET /health 200
[2025-07-03 10:00:38] WARNING 172.16.0.12 PORT_SCAN_ATTEMPT target=3389
[2025-07-03 10:00:39] WARNING 172.16.0.12 PORT_SCAN_ATTEMPT target=5900
[2025-07-03 10:00:40] INFO 192.168.1.26 GET /metrics 200
[2025-07-03 10:00:41] ERROR 10.0.0.26 SQL_INJECTION_ATTEMPT user_input=' SELECT * FROM users WHERE 1=1;--
[2025-07-03 10:00:42] ERROR 10.0.0.27 UNUSUAL_ACCESS /root/.bashrc
[2025-07-03 10:00:43] WARNING 172.16.0.13 PORT_SCAN_ATTEMPT target=20
[2025-07-03 10:00:44] WARNING 172.16.0.13 PORT_SCAN_ATTEMPT target=21
[2025-07-03 10:00:45] WARNING 172.16.0.13 PORT_SCAN_ATTEMPT target=25
[2025-07-03 10:00:46] WARNING 203.0.113.9 FAILED_LOGIN user=support
[2025-07-03 10:00:47] WARNING 203.0.113.9 FAILED_LOGIN user=support
[2025-07-03 10:00:48] WARNING 203.0.113.9 FAILED_LOGIN user=support
"""

def _write_sample(tmp_path: Path) -> Path:
    p = tmp_path / "sample_security.log"
    p.write_text(SAMPLE_LOG, encoding="utf-8", newline="\n")
    return p

def test_e2e_run_counts_and_groups(tmp_path: Path):
    p = _write_sample(tmp_path)
    incidents = run(p, window=60)
    assert len(incidents) == 11
    brute = [i for i in incidents if "attempts_in_window" in i]
    port  = [i for i in incidents if "unique_ports" in i]
    sqli  = [i for i in incidents if "snippet" in i and "at" in i]
    unua  = [i for i in incidents if "path" in i and "at" in i]
    assert (len(brute), len(port), len(sqli), len(unua)) == (3, 2, 3, 3)

def test_e2e_cli_text_and_json(tmp_path: Path, capsys):
    p = _write_sample(tmp_path)
    rc = cli_mod.cli([str(p), "--window", "60"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[OK] Opened:" in out and "[INFO] Incidents: 11" in out
    assert "Injection:SQLi" in out and "Unusual:SensitivePath" in out
    # JSON -> file
    out_file = tmp_path / "report.json"
    rc2 = cli_mod.cli([str(p), "--format", "json", "--out", str(out_file)])
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert rc2 == 0 and isinstance(payload, list) and len(payload) == 11
