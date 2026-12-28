"""Ways a checked folder tried to earn Verified, or to pass as code it isn't (independent review 2026-12-28)."""
import base64
import json
import os
from pathlib import Path
from typing import Any

import pytest

from pqdocket.claims import CLAIMS_FILE, evaluate, propose
from pqdocket.cli import main
from pqdocket.evidence import compare_code, gather
from pqdocket.rules import rules_for_line

KEX = "k = ECDH(P256).derive()\n"
A40 = "a" * 40
X_DER = bytes.fromhex("302e020100300506032b656e04220420") + bytes(range(200, 232))
ED_PUB = bytes.fromhex("302a300506032b6570032100") + bytes(range(200, 232))
ED_PEM = base64.b64encode(ED_PUB).decode()
X_PEM = "-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(X_DER).decode() + "\n-----END PRIVATE KEY-----\n"
BOM: dict[str, Any] = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}


def _make(root: Path, files: dict[str, str | bytes]) -> Path:
    for name, content in {"app.py": 'print("AES")\n', **files}.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return root


def _good_cbom(folder: Path) -> Path:
    path = folder / "good.json"
    path.write_text(json.dumps({**BOM, "metadata": {"tools": [{"name": "CBOMkit"}]}, "components": [
        {"type": "cryptographic-asset", "name": "AES", "bom-ref": "AES",
         "evidence": {"occurrences": [{"location": "app.py", "line": 1}]},
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae"}}}]}), encoding="utf-8")
    return path


def _verdict(tmp_path: Path, files: dict[str, str | bytes], *args: str) -> dict[str, Any]:
    root, out = _make(tmp_path / "app", files), tmp_path / "o.json"
    assert main(["check", str(root), "--no-save", "--cbom", str(_good_cbom(tmp_path)), "--cbom-covers", "**",
                 "--output", str(out), *args]) == 0
    first: dict[str, Any] = json.loads(out.read_text("utf-8"))["verdicts"][0]
    return first


HIDING: dict[str, dict[str, str | bytes]] = {
    "between DSA markers": {"kx.py": f"# -----BEGIN DSA PRIVATE KEY-----\n{KEX}# -----END DSA PRIVATE KEY-----\n"},
    "beside an SSH key": {"kx.py": KEX.strip() + " # ssh-ed25519 AAAAC3\n"},
    "base64-looking js": {"kx.js": "k=ECDH//" + A40 + "\n"},
    "base64-looking config": {"kx.properties": "curves=X25519//" + A40 + "\n"},
    "fake header inside a key": {"kx.py": f'K = """-----BEGIN PUBLIC KEY-----\n{ED_PEM}\nY: """; k: int = ECDH(); Z = """\n'
                                          '-----END PUBLIC KEY-----"""\n'},
    "licence in Scala": {"LICENSE.scala": KEX},
    "changelog in Perl": {"CHANGELOG.pl": KEX},
    "CMakeLists": {"CMakeLists.txt": "target_link_libraries(a ECDH)\n"},
    "code saved as txt": {"kx.py.txt": KEX},
    "svg with script": {"kx.svg": "<svg><script>ECDH()</script></svg>"},
    "key in a txt": {"server.txt": X_PEM},
    "key in a readme": {"README.md": "x\n" + X_PEM},
    "empty CBOM": {"bom.json": json.dumps({**BOM, "tls": {"groups": "X25519"}})},
    "empty pqdocket CBOM": {"bom.json": json.dumps({**BOM, "metadata": {"tools": [{"name": "pqdocket"}]}, "g": "X25519"})},
    "record-shaped json": {"cfg.json": json.dumps({
        "format": "pqdocket-record", "version": 1, "bundle": base64.b64encode(b"groups = X25519").decode(),
        "sha256": "0" * 64, "signer": {"key_id": "0" * 64, "ed25519": "", "ml_dsa_65": ""},
        "signatures": {"ed25519": "", "ml_dsa_65": ""}, "stamps": []})},
    "code in .git": {".git/kx.py": KEX},
    "shell in .svn": {".svn/kx.sh": "openssl dhparam 2048\n"},
    "key in a cache": {"__pycache__/k.pem": X_PEM},
    "two keys in one der": {"a.der": ED_PUB + X_DER},
    "utf-16 without a mark": {"kx.cs": "ECDiffieHellman.Create();".encode("utf-16-le")},
    "utf-7 python": {"kx.py": "# coding: utf-7\nk = +AEUAQwBEAEg-()\n"},
    "full-width letters": {"kx.py": "k = \uff25\uff23\uff24\uff28()\n"},
}


@pytest.mark.parametrize("name", HIDING)
def test_nothing_in_the_folder_can_hide_and_be_verified(tmp_path: Path, name: str) -> None:
    assert _verdict(tmp_path, HIDING[name])["verdict"] != "verified"


def test_the_baseline_is_verified(tmp_path: Path) -> None:
    v = _verdict(tmp_path, {"README.md": "hello\n", "LICENSE": "MIT\n"})
    assert v["verdict"] == "verified"
    assert "your statement" in v["headline"]          # --cbom-covers carried it: say so
    assert "README.md" in v["limitations"][0]          # what was not read is named


def test_claims_file_holds_only_claims(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {CLAIMS_FILE: json.dumps({"claims": [], "tls": {"groups": "X25519"}})})
    assert main(["check", str(root)]) == 2


def test_claims_file_is_never_followed_out_of_the_folder(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {})
    (root / CLAIMS_FILE).symlink_to(tmp_path / "outside.json")
    assert main(["check", str(root)]) == 2
    assert not (tmp_path / "outside.json").exists()


def test_exclude_never_reaches_through_a_link(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {"kx.js": "ECDH()\n"})
    (root / "node_modules").mkdir()
    (root / "node_modules" / "test_x.js").symlink_to(root / "kx.js")
    assert _verdict(tmp_path, {}, "--exclude", "**/test_*")["verdict"] == "not_compliant"


# ---- is this folder the code that was checked?

def _code(root: Path, *globs: str) -> dict[str, Any]:
    ctx = gather(root, [], exclude={root / CLAIMS_FILE}, exclude_globs=list(globs))
    code: dict[str, Any] = evaluate(propose(ctx), ctx)["inputs"]["code"]
    return code


def _link(path: Path, to: str) -> None:
    path.unlink(missing_ok=True)
    path.symlink_to(to)


CHANGES = {
    "link on a CBOM name": lambda r: ((r / "evil.py").write_text(KEX), _link(r / "bom.json", "evil.py")),
    "link in an excluded folder": lambda r: ((r / "evil.py").write_text(KEX), _link(r / "tests/l.py", "../evil.py")),
    "link on the claims file": lambda r: ((r / "evil.py").write_text(KEX), _link(r / CLAIMS_FILE, "evil.py")),
    "excluded file changed": lambda r: (r / "tests/t.py").write_text(KEX),
    "CBOM changed": lambda r: (r / "bom.json").write_text('{"kx": "X25519"}'),
    "new link": lambda r: _link(r / "kx.py", "/etc/hostname"),
    "new linked folder": lambda r: _link(r / "pkg", "/etc"),
    "new dependency folder": lambda r: ((r / "node_modules").mkdir(), (r / "node_modules/e.js").write_text(KEX)),
    "code in .git": lambda r: ((r / ".git").mkdir(), (r / ".git/e.py").write_text(KEX)),
    "unreadable folder": lambda r: ((r / "sec").mkdir(), (r / "sec/k.py").write_text(KEX), (r / "sec").chmod(0)),
    "unreadable file": lambda r: (r / "app.py").chmod(0),
}


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
@pytest.mark.parametrize("name", CHANGES)
def test_a_folder_that_differs_is_never_a_match(tmp_path: Path, name: str) -> None:
    root = _make(tmp_path / "app", {"tests/t.py": "x = 1\n", "bom.json": json.dumps(BOM)})
    code = _code(root, "tests/**")
    assert compare_code(code, root)[0]
    CHANGES[name](root)
    same = compare_code(code, root)[0]
    for p in (root / "sec", root / "app.py"):
        if p.exists():
            p.chmod(0o700)
    assert not same


def test_what_is_not_compared_is_always_said(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {"vendor/x.js": "x\n"})
    same, said = compare_code(_code(root), root)
    assert same and "Not compared: " in said and "vendor" in said and "exactly" not in said


def test_very_large_files_do_not_stall(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {})
    for name in ("big.bin", "x-bom.json"):
        with (root / name).open("wb") as fh:
            fh.truncate(60 << 30)  # sparse: takes no disk
    assert main(["check", str(root)]) == 0
    with (root / CLAIMS_FILE).open("wb") as fh:
        fh.truncate(60 << 30)
    assert main(["check", str(root)]) == 2


# ---- what is printed

def test_names_cannot_forge_lines(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fake = "[ok] app uses ML-KEM: Verified"
    root = _make(tmp_path / "app", {f"a\n{fake}\n\x1b[2K b.py": "ECDH()\n", f"d\n{fake}\n/vendor/x.js": "x\n"})
    assert main(["check", str(root), "--no-save", "--details"]) == 0
    out = capsys.readouterr().out
    assert fake not in [line.strip() for line in out.splitlines()] and "\x1b" not in out


def test_gaps_are_named_and_odd_names_can_be_saved(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _make(tmp_path / "app", {"kx.scala": "x\n"})
    (root / os.fsdecode(b"\xff.zzz")).write_text("x", encoding="utf-8")
    assert main(["check", str(root), "--no-save", "--details", "--output", str(tmp_path / "o.json")]) == 0
    assert "kx.scala" in capsys.readouterr().out


# ---- names

@pytest.mark.parametrize("line", [
    "ecdhKey = derive()", "generateX25519()", "ephemeralDH()", "from ecies import encrypt", "ElGamal.generate(2048)",
    "MQV()", "dh.DHParameterNumbers(p, g)", "Noise_NK_25519_ChaChaPoly_BLAKE2s", "EC_POINT_mul(g, r, n, q, m, c);",
    "openssl pkeyutl -derive -inkey a.pem", "k = DH.generate()", 'KeyAgreement.getInstance("DH")',
    "TLS_DH_RSA_WITH_AES_128_CBC_SHA",
])
def test_more_key_exchange_names(line: str) -> None:
    assert any(r.category in ("public_key", "key_establishment") and "shor" in r.quantum_relevance
               for r in rules_for_line(line))


@pytest.mark.parametrize("line", ["int DH_MAX = 3;", "SIZE_DH = 10", 'DE_DH = "x"', "ROW_DH=2", "import KeyAgreementForm"])
def test_ordinary_names_are_left_alone(line: str) -> None:
    assert not [r for r in rules_for_line(line) if r.category in ("public_key", "key_establishment")]


def test_bare_dh_is_only_possible() -> None:
    assert {r.category for r in rules_for_line("# DH = Dave Harris")} == {"public_key"}
