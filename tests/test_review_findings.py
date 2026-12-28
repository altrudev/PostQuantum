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
    "before a stray END": {"k.properties": f"curves=X25519 # -----END A----- -----BEGIN PUBLIC KEY-----{ED_PEM}-----END PUBLIC KEY-----\n"},
    "before the END": {"k.yaml": f"note: |\n  -----BEGIN PUBLIC KEY-----\n  {ED_PEM}\ncurves: X25519 # -----END PUBLIC KEY-----\n"},
    "before the END, py": {"k.py": f'K = """-----BEGIN PUBLIC KEY-----\n{ED_PEM}\n"""; k = ECDH(P) # -----END PUBLIC KEY-----\n'},
    "after the BEGIN": {"k.yaml": f'# -----BEGIN PUBLIC KEY----- "; curves: X25519\n{ED_PEM}\n-----END PUBLIC KEY-----\n'},
    "key in .git": {".git/server": X_PEM},
    "live hook": {".git/hooks/post-checkout": "#!/bin/sh\nopenssl dhparam 2048\n"},
    "code among git objects": {".git/objects/k.py": KEX},
    "config in __pycache__": {"__pycache__/tls.json": '{"groups": "X25519"}'},
    "script in .hg": {".hg/k": "#!/usr/bin/python\nECDH()\n"},
    "large ref": {".git/refs/heads/x": "ECDH()\n" * 60},
    "key at the head of a large image": {"s.png": X_PEM.encode() + b"\0" * 2_100_000},
    "der key called png": {"s.png": X_DER},
    "bare base64 key": {"s.txt": base64.b64encode(X_DER).decode() + "\n"},
    "utf-7 after a long line": {"k.py": "#" + "x" * 500 + "\n# coding: utf-7\nk = +AEUAQwBEAEg-()\n"},
    "utf-7 after a form feed": {"k.py": "#\f\f\n# coding: utf-7\nk = +AEUAQwBEAEg-()\n"},
    "namespaced svg script": {"k.svg": "<svg><s:script>ECDH()</s:script></svg>"},
    "scala saved as txt": {"k.scala.txt": KEX},
    "words in a fake key": {"g.conf": "# -----BEGIN DSA PRIVATE KEY-----\nMIIALAAA\nX25519\nsecp256r1\n" + "A" * 41
                            + "\n# -----END DSA PRIVATE KEY-----\n"},
    "path in a fake key": {"k.sh": "# -----BEGIN DSA PRIVATE KEY-----\nMIIALAAA\n/opt/x25519/keygen\n" + "A" * 38
                           + "\n# -----END DSA PRIVATE KEY-----\n"},
    "words in a one-line fake key": {"g.json": '{"k": "-----BEGIN DSA PRIVATE KEY-----\\nMIIALAAA\\nX25519\\nsecp256r1\\n'
                                               + "A" * 41 + '\\n-----END DSA PRIVATE KEY-----"}'},
    "name on the last line": {"g.conf": "# -----BEGIN DSA PRIVATE KEY-----\nMIIAGAAA" + "A" * 24
                              + "\nX25519AA\n# -----END DSA PRIVATE KEY-----\n"},
    "words padded to full lines": {"g.conf": "# -----BEGIN DSA PRIVATE KEY-----\nMIIALAAA" + "A" * 24 + "\n/opt/x25519/"
                                   + "a" * 20 + "\n# -----END DSA PRIVATE KEY-----\n"},
    "path in an ssh key": {"k.conf": "run ssh-ed25519 AAAA/x25519/keygen\n"},
    "ssh key in a large image": {"s.png": b"ssh-rsa AAAAB3NzaC1yc2E" + b"\0" * 2_100_000},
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
    "new hook": lambda r: ((r / ".git/hooks").mkdir(parents=True), (r / ".git/hooks/post-checkout").write_text("x")),
    "code among git objects": lambda r: ((r / ".git/objects").mkdir(parents=True), (r / ".git/objects/e.py").write_text(KEX)),
    "link in .git": lambda r: ((r / ".git").mkdir(), _link(r / ".git/k", "/etc/hostname")),
    "config in .svn": lambda r: ((r / ".svn").mkdir(), (r / ".svn/tls.json").write_text("{}")),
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


# ---- second round

def test_cache_and_git_folders_are_always_named(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {".git/HEAD": "ref: refs/heads/main\n", "__pycache__/a.pyc": b"\0"})
    code = _code(root)
    v = _verdict(tmp_path, {})
    assert v["verdict"] == "verified" and ".git, __pycache__" in v["limitations"][0]
    assert "the usual contents of .git, the usual contents of __pycache__" in compare_code(code, root)[1]


def test_a_real_clone_can_be_verified(tmp_path: Path) -> None:
    import subprocess
    root = _make(tmp_path / "app", {"README.md": "We moved off ECDH.\n", "LICENSE": "MIT\n", "package.json": "{}\n"})
    git = ["git", "-c", "user.name=a", "-c", "user.email=a@a", "-C", str(root)]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"], ["branch", "feature/x.py"], ["gc", "-q"]):
        subprocess.run([*git, *args], check=True)
    assert _verdict(tmp_path, {})["verdict"] == "verified"
    subprocess.run([*git, "worktree", "add", "-q", str(tmp_path / "wt" / "app")], check=True)
    (tmp_path / "wt" / "good").mkdir()
    out = tmp_path / "w.json"
    assert main(["check", str(tmp_path / "wt" / "app"), "--no-save", "--cbom", str(_good_cbom(tmp_path)),
                 "--cbom-covers", "**", "--output", str(out)]) == 0
    assert json.loads(out.read_text("utf-8"))["verdicts"][0]["verdict"] == "verified"


def test_a_deep_path_does_not_stall(tmp_path: Path) -> None:
    import time
    root = _make(tmp_path / "app", {"a/" * 900 + "x.py": "x = 1\n"})
    start = time.perf_counter()
    assert _verdict(tmp_path, {}, "--exclude", "**/test_*")["verdict"] == "verified"
    assert time.perf_counter() - start < 10 and root.exists()


@pytest.mark.parametrize("command", ["check", "scan"])
def test_an_odd_file_name_with_a_finding_is_reported(tmp_path: Path, command: str) -> None:
    root, out = _make(tmp_path / "app", {}), tmp_path / "o.json"
    (root / os.fsdecode(b"\xff.py")).write_text(KEX, encoding="utf-8")
    assert main([command, str(root), "--output", str(out), *(["--no-save"] if command == "check" else [])]) == 0
    assert "udcff.py" in out.read_text("utf-8")


def test_expanding_characters_do_not_slow_the_rules() -> None:
    import time
    start = time.perf_counter()
    rules_for_line("\ufdfa" * 660_000)
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize("pattern,name,hit", [
    ("**", "a/b.py", True), ("src/**", "src/a/b.py", True), ("src/**", "srcx/a.py", False), ("src", "src/a/b.py", True),
    ("tests/*.py", "tests/a.py", True), ("tests/*.py", "tests/a/b.py", False), ("**/test_*", "test_a.py", True),
    ("**/test_*", "a/b/test_c/d.py", True), ("**/test_*", "a/xtest_c.py", False), ("*.py", "a/b.py", False),
    ("a/**/c.py", "a/c.py", True), ("a/**/c.py", "a/b/b/c.py", True), ("a/**/c.py", "a/bc.py", False),
    ("[ab].py", "a.py", True), ("[!ab].py", "a.py", False), ("?.py", "a.py", True), ("a.py", "axpy", False),
    ("./src/", "src/a.py", True),
])
def test_patterns(pattern: str, name: str, hit: bool) -> None:
    from pqdocket.evidence import _matches
    assert bool(_matches(Path("/r"), [Path("/r") / name], [pattern])) is hit


@pytest.mark.parametrize("pattern", ["/etc/**", "../x", ""])
def test_patterns_stay_in_the_folder(tmp_path: Path, pattern: str) -> None:
    assert main(["check", str(tmp_path), "--no-save", "--exclude", pattern]) == 2


def test_claims_note_is_text(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {CLAIMS_FILE: '{"claims": [], "note": {"groups": "X25519"}}'})
    assert main(["check", str(root)]) == 2


# ---- third round

@pytest.mark.parametrize("one_line", [False, True])
def test_real_looking_keys_raise_no_alarm(one_line: bool) -> None:
    """Fixed random bodies of post-quantum key size: letters in key bytes are not names."""
    import random

    from pqdocket.keymaterial import unread_keys
    rng, alarms = random.Random(20261228), 0
    for _ in range(300):
        inner = rng.randbytes(4032)
        der = bytes.fromhex("30820fd2020100300b06096086480165030403120482") + len(inner).to_bytes(2, "big") + inner
        body = base64.b64encode(der[:2] + (len(der) - 4).to_bytes(2, "big") + der[4:]).decode()
        pem = "\n".join(["-----BEGIN PRIVATE KEY-----", *(body[i:i + 64] for i in range(0, len(body), 64)),
                         "-----END PRIVATE KEY-----"])
        alarms += bool(unread_keys(json.dumps({"k": pem}) if one_line else pem))
    assert alarms <= 1


def test_a_project_with_a_submodule_can_be_verified(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {".gitmodules": '[submodule "x"]\n\tpath = x\n', "x/.git": "gitdir: ../.git/modules/x\n"}
    assert _verdict(tmp_path, files)["verdict"] == "verified"


@pytest.mark.parametrize("pattern", ["[!]", "[z-a]"])
def test_a_broken_pattern_is_explained_or_literal(tmp_path: Path, pattern: str) -> None:
    assert main(["check", str(tmp_path), "--no-save", "--exclude", pattern]) in (0, 2)


def test_odd_folder_names_still_match_themselves(tmp_path: Path) -> None:
    root = _make(tmp_path / "app", {os.fsdecode(b"\xff/vendor/x.js"): "x\n"})
    assert compare_code(_code(root), root)[0]
