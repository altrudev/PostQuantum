import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("release_evidence", ROOT / "scripts" / "release_evidence.py")
assert _spec and _spec.loader
release_evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_evidence)


def _junit(path: Path, tests: int, failures: int = 0) -> Path:
    path.write_text(
        f'<testsuites><testsuite name="pytest" tests="{tests}" failures="{failures}" '
        f'errors="0" skipped="0"/></testsuites>', encoding="utf-8")
    return path


def _dist(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    dist.mkdir()
    from pqdocket import __version__
    (dist / f"pqdocket-{__version__}-py3-none-any.whl").write_bytes(b"wheel")
    return dist


@pytest.fixture(autouse=True)
def _clean_source(monkeypatch: pytest.MonkeyPatch) -> None:
    # A committed, clean tree: HEAD is known and `git status` prints nothing.
    monkeypatch.setattr(release_evidence, "git", lambda *args: "a" * 40 if args[0] == "rev-parse" else "")


def test_record_describes_release(tmp_path: Path) -> None:
    out = tmp_path / "evidence.json"
    code = release_evidence.main(["--dist", str(_dist(tmp_path)),
                                  "--junit", str(_junit(tmp_path / "j.xml", 5)), "--out", str(out)])
    record = json.loads(out.read_text("utf-8"))
    assert code == 0
    assert record["tests"]["passed"] == 5
    assert record["artifacts"][0]["sha256"] == release_evidence.hashlib.sha256(b"wheel").hexdigest()
    assert record["rules"]["count"] == len(record["rules"]["ids"]) > 0
    assert "does not vouch" in record["statement"]


def test_failing_tests_block_release(tmp_path: Path) -> None:
    code = release_evidence.main(["--dist", str(_dist(tmp_path)), "--junit",
                                  str(_junit(tmp_path / "j.xml", 5, failures=1)),
                                  "--out", str(tmp_path / "e.json")])
    assert code == 1


def test_missing_artifacts_block_release(tmp_path: Path) -> None:
    code = release_evidence.main(["--dist", str(tmp_path / "nothing"), "--junit",
                                  str(_junit(tmp_path / "j.xml", 5)), "--out", str(tmp_path / "e.json")])
    assert code == 1


def test_artifact_with_wrong_version_blocks_release(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "pqdocket-0.0.1-py3-none-any.whl").write_bytes(b"old")
    code = release_evidence.main(["--dist", str(dist), "--junit",
                                  str(_junit(tmp_path / "j.xml", 5)), "--out", str(tmp_path / "e.json")])
    assert code == 1
