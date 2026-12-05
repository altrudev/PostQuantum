import json
from pathlib import Path

from pqdocket import scanner
from pqdocket.scanner import scan_path


def test_line_level_evidence(tmp_path: Path) -> None:
    (tmp_path / "crypto.py").write_text("key = RSA.generate(3072)\n", encoding="utf-8")
    report = scan_path(tmp_path)
    assert report.summary.files_scanned == 1
    assert report.findings[0].evidence.path == "crypto.py"
    assert report.findings[0].status == "detected"
    json.dumps(report.to_dict())


def test_javascript_module_files_are_scanned(tmp_path: Path) -> None:
    # ES modules (.mjs/.cjs, .mts/.cts) hold real signing code in many projects.
    for name in ("sign.mjs", "legacy.cjs", "types.mts", "old.cts"):
        (tmp_path / name).write_text('const alg = "Ed25519";\n', encoding="utf-8")
    report = scan_path(tmp_path)
    assert report.summary.files_scanned == 4
    assert {f.evidence.path for f in report.findings} == {"sign.mjs", "legacy.cjs", "types.mts", "old.cts"}


def test_repo_inside_a_skip_named_folder_is_still_scanned(tmp_path: Path) -> None:
    # A checkout at ~/build/myapp must not be treated as a build output folder.
    repo = tmp_path / "build" / "myapp"
    repo.mkdir(parents=True)
    (repo / "a.py").write_text("key = RSA.generate(2048)\n", encoding="utf-8")
    report = scan_path(repo)
    assert report.summary.files_scanned == 1
    assert report.summary.findings == 1


def test_skip_dirs_inside_the_target_are_still_skipped(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("RSA\n", encoding="utf-8")
    (tmp_path / "app.js").write_text("RSA\n", encoding="utf-8")
    report = scan_path(tmp_path)
    assert {f.evidence.path for f in report.findings} == {"app.js"}


def test_oversized_files_are_counted_as_skipped(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(scanner, "MAX_FILE_BYTES", 10)
    big = tmp_path / "big.py"
    big.write_text("key = RSA.generate(2048)\n", encoding="utf-8")
    assert scan_path(tmp_path).summary.files_skipped == 1
    assert scan_path(big).summary.files_skipped == 1


def test_files_of_unlisted_types_are_counted_not_hidden(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("RSA\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM x\n", encoding="utf-8")
    (tmp_path / "server.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "README").write_text("x\n", encoding="utf-8")
    summary = scan_path(tmp_path).summary
    assert summary.files_scanned == 1
    assert summary.files_not_scanned == 2  # skipped folders are excluded, not counted


def test_single_file_of_unlisted_type_is_counted(tmp_path: Path) -> None:
    target = tmp_path / "Dockerfile"
    target.write_text("FROM x\n", encoding="utf-8")
    summary = scan_path(target).summary
    assert (summary.files_scanned, summary.files_not_scanned) == (0, 1)
