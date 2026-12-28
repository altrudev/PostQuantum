"""One strange file must not stall a check, crash it, or change its verdict to the better."""
import json
import time
from pathlib import Path
from typing import Any

import pytest

from pqdocket.claims import CLAIMS_FILE
from pqdocket.cli import main
from pqdocket.record import RECORD_OPEN


def _len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def _key_with_oid(n: int) -> bytes:
    oid = _der(6, b"\x2a" + b"\x81" * n + b"\x01")
    return _der(0x30, _der(0x30, oid) + _der(3, b"\0a"))


FILES: dict[str, tuple[str, bytes]] = {
    "3 KB OID": ("k.der", _key_with_oid(3_000)),
    "1.9 MB OID": ("k.der", _key_with_oid(1_900_000)),
    "record tags, never closed": ("x.html", RECORD_OPEN.encode() * 80_000),
    "nested lists": ("x.json", b"[" * 200_000 + b"]" * 200_000),
    "nested objects in a CBOM name": ("cbom.json", b'{"a":' * 100_000 + b"1" + b"}" * 100_000),
}


@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("command", ["scan", "check"])
def test_hostile_file_is_quick_and_does_not_crash(
        tmp_path: Path, name: str, command: str, capsys: pytest.CaptureFixture[str]) -> None:
    file, data = FILES[name]
    (tmp_path / "a.py").write_text("ECDH()\n", encoding="utf-8")
    (tmp_path / file).write_bytes(data)
    start = time.perf_counter()
    assert main([command, str(tmp_path), *(["--no-save"] if command == "check" else [])]) == 0
    assert time.perf_counter() - start < 15
    out = capsys.readouterr().out
    assert "ECDH" in out  # the rest of the folder was still looked at


def _doc(**change: Any) -> dict[str, Any]:
    asset = {"type": "cryptographic-asset", "name": "a", "bom-ref": "a"}
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{**asset, **change}]}


def _suite(value: Any) -> dict[str, Any]:
    return {"assetType": "protocol", "protocolProperties": {"cipherSuites": value}}


BAD = [{**_doc(properties=5), "metadata": {"tools": [{"name": "pqdocket"}]}}, _doc(evidence={"occurrences": 5}), _doc(cryptoProperties=_suite(5)),
       _doc(cryptoProperties=_suite([{"algorithms": 5}])), {**_doc(), "metadata": {"tools": {"components": 5}}},
       {**_doc(), "dependencies": [{"ref": "a", "dependsOn": 5}]}]


@pytest.mark.parametrize("doc", BAD, ids=range(len(BAD)))
def test_wrong_types_in_a_cbom_are_refused_not_skipped(
        tmp_path: Path, doc: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    path = tmp_path / "cbom.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert main(["check", str(tmp_path), "--no-save"]) == 0  # found in the folder: named as skipped
    assert "must be a list" in capsys.readouterr().out
    assert main(["check", str(tmp_path), "--no-save", "--cbom", str(path)]) == 2  # given: refused
    assert "must be a list" in capsys.readouterr().err


def test_odd_references_do_not_crash(tmp_path: Path) -> None:
    (tmp_path / "cbom.json").write_text(json.dumps(_doc(**{"bom-ref": ["x"]})), encoding="utf-8")
    assert main(["check", str(tmp_path), "--no-save"]) == 0


def test_deep_components_are_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    doc: dict[str, Any] = {"type": "library"}
    for _ in range(150):
        doc = {"type": "library", "components": [doc]}
    path = tmp_path / "x.json"
    path.write_text(json.dumps({**_doc(), "components": [doc]}), encoding="utf-8")
    assert main(["import", str(path)]) == 2
    assert "nested" in capsys.readouterr().err


@pytest.mark.parametrize("content", ["[" * 100_000 + "]" * 100_000,
                                     '{"claims": [{"id": "a", "template": [], "statement": "", "scope": {}}]}'])
def test_strange_claims_file_fails_clearly(tmp_path: Path, content: str, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / CLAIMS_FILE).write_text(content, encoding="utf-8")
    assert main(["check", str(tmp_path)]) == 2
    assert "pqdocket: claim:" in capsys.readouterr().err


def test_a_broken_cbom_in_the_folder_blocks_verified(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    (root / "cbom.json").write_text(json.dumps(BAD[1]), encoding="utf-8")
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_doc(evidence={"occurrences": [{"location": "a.py"}]}, name="AES")), encoding="utf-8")
    out = tmp_path / "o.json"
    assert main(["check", str(root), "--no-save", "--cbom", str(good), "--output", str(out)]) == 0
    v = json.loads(out.read_text("utf-8"))["verdicts"][0]
    assert v["verdict"] == "partial" and any("cbom.json" in g["what"] for g in v["missing"])
