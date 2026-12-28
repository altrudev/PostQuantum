"""A signed verdict says which code it is about, and a folder can be checked against it."""
import base64
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from pqdocket import evidence
from pqdocket import record as R
from pqdocket.claims import ClaimError, evaluate, propose
from pqdocket.cli import main
from pqdocket.codeprint import fingerprint, git_head
from pqdocket.evidence import compare_code, gather

try:
    R.openssl()
    HAVE_OPENSSL = True
except R.RecordError:
    HAVE_OPENSSL = False
needs_openssl = pytest.mark.skipif(not HAVE_OPENSSL, reason="needs OpenSSL 3.5+ with ML-DSA")
COMMIT = "ab" * 20


def _project(root: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    (root / "src" / "b.py").write_text("y = 2\n", encoding="utf-8")
    (root / "README.md").write_text("hello\n", encoding="utf-8")
    return root


def _code(root: Path, **kw: Any) -> dict[str, Any]:
    ctx = gather(root, [], exclude=set(), **kw)
    result = evaluate(propose(ctx), ctx)
    code: dict[str, Any] = result["inputs"]["code"]
    return code


def test_fingerprint_is_the_documented_recipe(tmp_path: Path) -> None:
    root = _project(tmp_path / "app")
    h = hashlib.sha256(b"pqdocket-code-v1\n")
    for name in ("README.md", "a.py", "src/b.py"):
        h.update(name.encode() + b"\0" + hashlib.sha256((root / name).read_bytes()).hexdigest().encode() + b"\n")
    assert _code(root)["fingerprint"] == h.hexdigest()


@pytest.mark.parametrize("change", ["edit", "add", "remove", "rename", "readme", "swap"])
def test_any_change_is_noticed(tmp_path: Path, change: str) -> None:
    root = _project(tmp_path / "app")
    code = _code(root)
    copy = tmp_path / "copy"
    shutil.copytree(root, copy)
    assert compare_code(code, copy)[0]
    if change == "edit":
        (copy / "a.py").write_text("x = 2\n", encoding="utf-8")
    elif change == "add":
        (copy / "new.bin").write_bytes(b"\0")
    elif change == "remove":
        (copy / "a.py").unlink()
    elif change == "rename":
        (copy / "a.py").rename(copy / "c.py")
    elif change == "readme":
        (copy / "README.md").write_text("bye\n", encoding="utf-8")
    else:
        a, b = (copy / "a.py").read_bytes(), (copy / "src/b.py").read_bytes()
        (copy / "a.py").write_bytes(b)
        (copy / "src/b.py").write_bytes(a)
    assert not compare_code(code, copy)[0]


def test_excluded_files_are_named_and_still_part_of_the_code(tmp_path: Path) -> None:
    root = _project(tmp_path / "app")
    code = _code(root, exclude_globs=["src/**"])
    assert code["exclude"] == ["src/**"] and code["files"] == 3
    (root / "src" / "b.py").write_text("changed\n", encoding="utf-8")
    assert not compare_code(code, root)[0]


def test_a_file_changing_during_the_check_stops_it(tmp_path: Path) -> None:
    root = _project(tmp_path / "app")
    ctx = gather(root, [], exclude=set())
    (root / "a.py").write_text("ECDH()\n", encoding="utf-8")
    with pytest.raises(ClaimError, match="changed while"):
        evaluate(propose(ctx), ctx)


def test_unreadable_file_never_matches_a_readable_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _project(tmp_path / "app")
    whole = fingerprint(root, [root / "a.py"])
    assert fingerprint(root, [root / "a.py", root / "gone.py"]) != whole


@pytest.mark.parametrize("code", [None, {}, {"fingerprint": 5, "left_out": [], "exclude": []},
                                  {"fingerprint": "x", "left_out": 5, "exclude": []}])
def test_a_record_without_code_never_matches(tmp_path: Path, code: Any) -> None:
    assert not compare_code(code, _project(tmp_path / "app"))[0]


def test_git_head_is_read_as_text(tmp_path: Path) -> None:
    git = tmp_path / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    assert git_head(tmp_path) is None
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git / "packed-refs").write_text(f"# pack-refs\n{COMMIT} refs/heads/main\n", encoding="utf-8")
    assert git_head(tmp_path) == COMMIT
    (git / "refs" / "heads" / "main").write_text("cd" * 32 + "\n", encoding="utf-8")
    assert git_head(tmp_path) == "cd" * 32
    (git / "HEAD").write_text(COMMIT + "\n", encoding="utf-8")
    assert git_head(tmp_path) == COMMIT


@pytest.mark.parametrize("head", ["ref: ../../secret", "ref: refs/../../x", "ref: refs/heads/none", "junk", ""])
def test_strange_git_heads_give_nothing(tmp_path: Path, head: str) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text(head, encoding="utf-8")
    assert git_head(tmp_path) is None


@needs_openssl
def test_signed_record_names_its_code_and_hides_local_paths(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, keys, page = _project(tmp_path / "private-place" / "app"), tmp_path / "k", tmp_path / "private-place/app/r.html"
    assert main(["keygen", "--keys", str(keys)]) == 0
    (root / "bad.cbom.json").write_text("{}", encoding="utf-8")
    argv = ["check", str(root), "--sign", "--keys", str(keys), "--record", str(page), "--output", str(root / "v.json")]
    assert main(argv) == 0
    bundle = base64.b64decode(json.loads(page.with_suffix(".json").read_text("utf-8"))["bundle"]).decode()
    assert "private-place" not in bundle and '"signed_from":"check"' in bundle
    capsys.readouterr()
    assert main(["verify", str(page), "--code", str(root)]) == 0  # the outputs in the folder don't disturb it
    assert "are the ones that were checked" in capsys.readouterr().out
    (root / "a.py").write_text("ECDH()\n", encoding="utf-8")
    assert main(["verify", str(page), "--code", str(root)]) == 1
    assert "NOT VALID FOR THIS FOLDER" in capsys.readouterr().out
    assert main(["verify", str(page)]) == 0  # the record itself is still genuine


@needs_openssl
def test_signing_a_saved_file_says_so(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, keys, page = _project(tmp_path / "app"), tmp_path / "k", tmp_path / "r.html"
    assert main(["keygen", "--keys", str(keys)]) == 0
    assert main(["check", str(root), "--no-save", "--output", str(tmp_path / "v.json")]) == 0
    saved = json.loads((tmp_path / "v.json").read_text("utf-8"))
    (tmp_path / "v.json").write_text(json.dumps({**saved, "signed_from": "check"}), encoding="utf-8")
    assert main(["sign", str(tmp_path / "v.json"), "--keys", str(keys), "--record", str(page)]) == 0
    capsys.readouterr()
    assert main(["verify", str(page)]) == 0
    assert "could have been edited" in capsys.readouterr().out


def test_git_is_never_run() -> None:
    assert "subprocess" not in Path(evidence.__file__).read_text("utf-8")
