import json
from pqcheck.scanner import scan_path

def test_line_level_evidence(tmp_path):
    (tmp_path / "crypto.py").write_text("key = RSA.generate(3072)\n", encoding="utf-8")
    report = scan_path(tmp_path)
    assert report.summary.files_scanned == 1
    assert report.findings[0].evidence.path == "crypto.py"
    assert report.findings[0].status == "detected"
    json.dumps(report.to_dict())
