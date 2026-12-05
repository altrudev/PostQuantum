import json
from pqcheck.scanner import scan_path

def test_line_level_evidence(tmp_path):
    (tmp_path / "crypto.py").write_text("key = RSA.generate(3072)\n", encoding="utf-8")
    report = scan_path(tmp_path)
    assert report.summary.files_scanned == 1
    assert report.findings[0].evidence.path == "crypto.py"
    assert report.findings[0].status == "detected"
    json.dumps(report.to_dict())


def test_javascript_module_files_are_scanned(tmp_path):
    # ES modules (.mjs/.cjs, .mts/.cts) hold real signing code in many projects.
    for name in ("sign.mjs", "legacy.cjs", "types.mts", "old.cts"):
        (tmp_path / name).write_text('const alg = "Ed25519";\n', encoding="utf-8")
    report = scan_path(tmp_path)
    assert report.summary.files_scanned == 4
    assert {f.evidence.path for f in report.findings} == {"sign.mjs", "legacy.cjs", "types.mts", "old.cts"}
