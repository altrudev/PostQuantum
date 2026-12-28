"""Verified has to be earned: nothing in the checked folder may vouch for itself, and nothing
pqdocket couldn't read or classify may pass as clean."""
import base64
import json
import time
from pathlib import Path
from typing import Any

import pytest

from pqdocket.cbom import load_cbom
from pqdocket.claims import CLAIMS_FILE
from pqdocket.cli import main
from pqdocket.keymaterial import pem_facts, unread_keys
from pqdocket.rules import rules_for_line
from pqdocket.scanner import MAX_FILE_BYTES, scan_path

NKE = "no-classical-key-establishment"
X25519_DER = bytes.fromhex("302e020100300506032b656e04220420") + bytes(range(32))
X25519_PEM = "-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(X25519_DER).decode() + "\n-----END PRIVATE KEY-----\n"


def _asset(name: str, family: str | None, primitive: str | None, where: str = "a.py",
           **extra: Any) -> dict[str, Any]:
    props = {k: v for k, v in (("algorithmFamily", family), ("primitive", primitive)) if v}
    return {"type": "cryptographic-asset", "bom-ref": name, "name": name,
            "evidence": {"occurrences": [{"location": where, "line": 1}]},
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}, **extra}


AES = _asset("AES-256", "AES", "ae")


def _run(tmp_path: Path, files: dict[str, str | bytes], assets: list[dict[str, Any]] | None = None,
         *args: str, give: bool = True, tool: str = "CBOMkit") -> dict[str, dict[str, Any]]:
    root = tmp_path / "app"
    for name, content in {"a.py": "x = 1\n", **files}.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    cbom = (tmp_path if give else root) / "app.cdx.json"
    cbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7",
                                "metadata": {"tools": {"components": [{"name": tool, "version": "1"}]}},
                                "components": [AES] if assets is None else assets}), encoding="utf-8")
    out = tmp_path / "out.json"
    argv = ["check", str(root), "--no-save", "--output", str(out), *args]
    assert main([*argv, "--cbom", str(cbom)] if give else argv) == 0
    return {v["template"]: v for v in json.loads(out.read_text("utf-8"))["verdicts"]}


def test_verified_is_still_reachable(tmp_path: Path) -> None:
    assert _run(tmp_path, {})[NKE]["verdict"] == "verified"


# ---- who supplies the evidence

def test_a_cbom_found_in_the_folder_never_earns_verified(tmp_path: Path) -> None:
    v = _run(tmp_path, {}, give=False)[NKE]
    assert v["verdict"] == "partial" and "you vouch for" in v["missing"][0]["what"]


def test_a_cbom_found_in_the_folder_still_counts_against(tmp_path: Path) -> None:
    v = _run(tmp_path, {}, [_asset("k", "ECDH", "key-agree")], give=False)[NKE]
    assert v["verdict"] == "not_compliant"


def test_cbom_must_speak_for_every_code_file(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {f"src/m{i}.c": "int f(void);\n" for i in range(20)}
    v = _run(tmp_path, files)[NKE]
    assert v["verdict"] == "partial" and "20 code file(s)" in v["missing"][0]["what"]


def test_operator_can_state_what_the_tool_read_and_it_is_written_down(tmp_path: Path) -> None:
    v = _run(tmp_path, {"src/m.c": "int f(void);\n"}, None, "--cbom-covers", "src/**")[NKE]
    assert v["verdict"] == "verified"
    assert "operator states that the CBOM tool read: src/**" in v["limitations"][0]


def test_cbom_covers_needs_a_cbom(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", str(tmp_path), "--no-save", "--cbom-covers", "**"]) == 2
    assert "needs --cbom" in capsys.readouterr().err


def test_a_readme_is_not_evidence_of_use(tmp_path: Path) -> None:
    v = _run(tmp_path, {"README.md": "x", "pom.xml": "<artifactId>bcprov</artifactId>", "b.py": "# ML-KEM\n"},
             [_asset("ML-KEM-768", "ML-KEM", "kem", "README.md")])
    assert v["uses-ml-kem"]["verdict"] == "partial"


@pytest.mark.parametrize("tool", ["CBOMkit", "pqdocket"])
def test_a_label_in_a_cbom_cannot_clear_rsa(tmp_path: Path, tool: str) -> None:
    label = [{"name": "pqdocket:quantum_relevance", "value": "standardized_pqc_candidate"}]
    v = _run(tmp_path, {}, [AES, _asset("RSA-OAEP", "RSAES-OAEP", "pke", properties=label)], tool=tool)[NKE]
    assert v["verdict"] != "verified"


def test_pqdocket_own_cbom_is_not_independent(tmp_path: Path) -> None:
    assert _run(tmp_path, {}, tool="pqdocket")[NKE]["verdict"] == "partial"


# ---- unknown is not clean

@pytest.mark.parametrize("asset,expected", [
    (_asset("HPKE", "HPKE", "kem"), "unknown"),
    (_asset("FooKX", None, "key-agree"), "unknown"),
    (_asset("k", "ecdh", "key-agree"), "not_compliant"),
    (_asset("curve25519", None, "key-agree"), "not_compliant"),
    (_asset("mystery", None, None), "partial"),
])
def test_unclassified_assets_block_verified(tmp_path: Path, asset: dict[str, Any], expected: str) -> None:
    assert _run(tmp_path, {}, [AES, asset])[NKE]["verdict"] == expected


@pytest.mark.parametrize("files,expected", [
    ({"a.py": f'K = """\n{X25519_PEM}"""\n'}, "not_compliant"),
    ({"c.yaml": "key: |\n" + "".join(f"  {x}\n" for x in X25519_PEM.splitlines())}, "not_compliant"),
    ({"k.der": X25519_DER}, "not_compliant"),
    ({"sa.json": json.dumps({"private_key": X25519_PEM})}, "not_compliant"),
    ({"sa.json": json.dumps({"k": json.dumps({"private_key": X25519_PEM})})}, "not_compliant"),
    ({"a.py": 'run("openssl dhparam -out d.pem 2048")\n'}, "not_compliant"),
    ({"a.py": 'run("openssl genrsa 2048")\n'}, "unknown"),
    ({"a.py": 'K = "-----BEGIN ENCRYPTED PRIVATE KEY-----\\nMIIB\\n-----END ENCRYPTED PRIVATE KEY-----"\n'}, "partial"),
    ({"a.py": 'K = "-----BEGIN PRIVATE KEY-----"\n'}, "partial"),
])
def test_keys_and_commands_the_scan_finds_reach_the_verdict(
        tmp_path: Path, files: dict[str, str | bytes], expected: str) -> None:
    assert _run(tmp_path, files)[NKE]["verdict"] == expected


@pytest.mark.parametrize("files", [
    {"tls.json": '{"tool": {"name": "pqdocket"}, "kx": "ECDH"}'},
    {".svn/kex.py": "ECDH()\n"},
])
def test_nothing_hides_by_what_it_calls_itself(tmp_path: Path, files: dict[str, str | bytes]) -> None:
    v = _run(tmp_path, files)[NKE]
    assert v["verdict"] == "partial" and next(iter(files)).split("/")[0] in v["missing"][0]["what"]


def test_exclusions_show_in_the_headline_and_every_dependency_folder_is_named(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {f"p{i}/vendor/k.py": "ECDH()\n" for i in range(5)}
    v = _run(tmp_path, {**files, "kx/k.py": "ECDH()\n"}, None, "--exclude", "kx/**")[NKE]
    assert "leaving out 1 file(s) by --exclude" in v["headline"]
    assert all(f"p{i}/vendor" in v["limitations"][0] for i in range(5))


# ---- code and keys on one line

def test_code_beside_a_key_is_checked_and_key_bytes_are_not_shown(tmp_path: Path) -> None:
    one = X25519_PEM.replace("\n", "\\n")
    (tmp_path / "a.py").write_text(f'K = "{one}"; S = ECDH()\n', encoding="utf-8")
    report = scan_path(tmp_path)
    assert {f.rule_id for f in report.findings} == {"PQC-PKEY-001", "PQC-KEYEX-002"}
    assert base64.b64encode(X25519_DER).decode()[:20] not in json.dumps(report.to_dict())


@pytest.mark.parametrize("unit", ["-----BEGIN A-----", "-----BEGIN A-----x-----END A-----", "-----END A-----",
                                  "-----BEGIN "])
def test_repeated_markers_on_one_line_stay_quick(unit: str) -> None:
    text = unit * (MAX_FILE_BYTES // len(unit))
    start = time.perf_counter()
    pem_facts(text), unread_keys(text)
    assert time.perf_counter() - start < 10


# ---- the claims file says which claims to check, not what they mean

def _claims(**change: Any) -> str:
    claim = {"id": f"{NKE}@app", "template": NKE, "statement": "app has no classical key establishment",
             "scope": {"kind": "folder", "target": "app"}, "source": "auto", "enabled": True, "added_at": "x", **change}
    return json.dumps({"pqdocket_claims_version": "1.0.0", "claims": [claim]})


def test_claim_wording_and_id_are_always_our_own(tmp_path: Path) -> None:
    v = _run(tmp_path, {CLAIMS_FILE: _claims(id="gold-seal", statement="app is certified quantum-safe")})[NKE]
    assert (v["claim_id"], v["statement"]) == (f"{NKE}@app", "app has no classical key establishment")


def test_claim_kind_cannot_dodge_the_target_check(tmp_path: Path) -> None:
    root = tmp_path / "app"
    out = _run(tmp_path, {CLAIMS_FILE: _claims(scope={"kind": "endpoint", "target": "bank.example"})})
    verdicts = json.loads((tmp_path / "out.json").read_text("utf-8"))["verdicts"]
    bank = next(v for v in verdicts if v["scope"]["target"] == "bank.example")
    assert root.exists() and out and bank["verdict"] == "unknown" and "but the folder checked" in bank["headline"]


def test_a_claim_turned_off_is_listed_as_not_checked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    v = _run(tmp_path, {"a.py": "ECDH()\n", CLAIMS_FILE: _claims(enabled=False)})[NKE]
    assert v["verdict"] == "unknown" and "turned off in the claims file" in v["headline"]
    assert "turned off in the claims file" in capsys.readouterr().out


def test_a_claim_listed_twice_is_refused(tmp_path: Path) -> None:
    data = json.loads(_claims())
    data["claims"].append({**data["claims"][0], "id": "other", "enabled": False})
    (tmp_path / CLAIMS_FILE).write_text(json.dumps(data), encoding="utf-8")
    assert main(["check", str(tmp_path)]) == 2


# ---- names as code really spells them

@pytest.mark.parametrize("line", [
    "ECDH_compute_key(out, len, pub, key, NULL);", "EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);",
    "EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL);", "DH_generate_key(dh);", "crypto.createECDH(curve)",
    "crypto.createDiffieHellman(2048)", "crypto_box_easy(c, m, n, nonce, pk, sk);",
    "crypto_kx_client_session_keys(rx, tx, pk, sk, spk);", "crypto_scalarmult(q, n, p);", "nacl.box(m, n, pk, sk)",
    "from nacl.public import Box", "use x25519_dalek::EphemeralSecret;", "X25519PrivateKey.generate()",
    "KeyAgreement.getInstance(\"XDH\")", "ECDiffieHellman.Create()", "sodium_crypto_box_seal($m, $pk)",
    "Curve25519.KeyAgreement.PrivateKey()", "mbedtls_ecdh_calc_secret(&ctx);", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "KexAlgorithms curve25519-sha256",
])
def test_key_exchange_calls_are_certain(line: str) -> None:
    assert any(r.category == "key_establishment" and "shor" in r.quantum_relevance for r in rules_for_line(line))


@pytest.mark.parametrize("line", [
    "EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", 'import "golang.org/x/crypto/curve25519"',
    'curve25519-dalek = "4"', "elliptic.P256()", "tls.CurveP256", 'KeyPairGenerator.getInstance("EC")',
    "openssl_pkey_derive($pub, $priv)", "P256.KeyAgreement.PrivateKey()", "generate_rsa_key(2048)",
    "wc_curve25519_shared_secret(&a, &b, out, &n);",
])
def test_ambiguous_calls_are_at_least_possible(line: str) -> None:
    assert any(r.category in ("public_key", "key_establishment") and "shor" in r.quantum_relevance
               for r in rules_for_line(line))


@pytest.mark.parametrize("line", [
    "X25519MLKEM768", "x25519_kyber768", "crypto_secretbox_easy(c, m, n, k);", "WIDTH = 3", "adhesive", "MAXDHCP = 1",
    "universal", "traversal", "crypto_scalarmult_ed25519(q, n, p);", "dhcp_client", "step2560 = 1",
])
def test_lookalikes_are_not_classical_key_exchange(line: str) -> None:
    assert not [r.rule_id for r in rules_for_line(line) if r.category in ("public_key", "key_establishment")
                and "shor" in r.quantum_relevance]


# ---- pqdocket's own label inside a CBOM (each half of the guard on its own)

def _load(tmp_path: Path, tool: str, asset: dict[str, Any]) -> str:
    path = tmp_path / "x.cdx.json"
    label = [{"name": "pqdocket:quantum_relevance", "value": "standardized_pqc_candidate"}]
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7",
                                "metadata": {"tools": [{"name": tool}]},
                                "components": [{**asset, "properties": label}]}), encoding="utf-8")
    return load_cbom(path)[1][0].quantum_relevance


def test_label_from_another_tool_is_ignored(tmp_path: Path) -> None:
    assert _load(tmp_path, "CBOMkit", _asset("mystery", None, None)) == "unknown"


def test_label_from_pqdocket_cannot_clear_a_classical_family(tmp_path: Path) -> None:
    assert _load(tmp_path, "pqdocket", _asset("k", "RSAES-OAEP", "pke")) == "vulnerable_to_large_scale_shor"
