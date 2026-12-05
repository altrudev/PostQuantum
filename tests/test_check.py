import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from pqdocket.claims import (
    CLAIMS_FILE,
    ClaimError,
    evaluate,
    load_claims,
    merge,
    parse_claim,
    propose,
    save_claims,
)
from pqdocket.cli import main
from pqdocket.evidence import gather

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "verdicts.schema.json").read_text("utf-8"))


def _project(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return tmp_path


def _check(root: Path, cboms: list[Path] | None = None) -> dict[str, Any]:
    ctx = gather(root, cboms or [], exclude={root / CLAIMS_FILE})
    result = evaluate(propose(ctx), ctx)
    jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.FormatChecker()).validate(result)
    return result


def _verdict(result: dict[str, Any], template: str) -> dict[str, Any]:
    return next(v for v in result["verdicts"] if v["template"] == template)


def _cbom(path: Path, components: list[dict[str, Any]]) -> Path:
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7",
                                "metadata": {"tools": {"components": [{"name": "CBOMkit", "version": "2"}]}},
                                "components": components}), encoding="utf-8")
    return path


def _algo(name: str, family: str, primitive: str, location: str = "src/app.py") -> dict[str, Any]:
    return {"type": "cryptographic-asset", "bom-ref": name, "name": name,
            "evidence": {"occurrences": [{"location": location, "line": 3}]},
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"algorithmFamily": family, "primitive": primitive}}}


NKE = "no-classical-key-establishment"


def test_clean_folder_is_only_partly_shown(tmp_path: Path) -> None:
    result = _check(_project(tmp_path, {"app.py": "print('hi')\n"}))
    assert [v["template"] for v in result["verdicts"]] == [NKE]
    v = _verdict(result, NKE)
    assert v["verdict"] == "partial"
    assert "CBOMkit" in v["missing"][0]["next_step"]
    assert result["signed"] is False


def test_ecdh_is_not_met_with_location(tmp_path: Path) -> None:
    v = _verdict(_check(_project(tmp_path, {"tls.py": "x = 1\nshared = priv.exchange(ec.ECDH(), peer)\n"})), NKE)
    assert v["verdict"] == "not_compliant"
    assert any("tls.py:2" in e for e in v["evidence"])


def test_rsa_alone_is_unknown_and_asks_which_use(tmp_path: Path) -> None:
    v = _verdict(_check(_project(tmp_path, {"keys.py": "key = RSA.generate(3072)\n"})), NKE)
    assert v["verdict"] == "unknown"
    assert "key exchange or signatures" in v["missing"][0]["what"]


@pytest.mark.parametrize("files,where", [
    ({"dh.pem": "-----BEGIN DH PARAMETERS-----\nMIIB\n-----END DH PARAMETERS-----\n"}, "dh.pem:1"),
    ({"Dockerfile": "FROM nginx\nRUN openssl dhparam -out /etc/dh.pem 2048\n"}, "Dockerfile:2"),
    ({"deploy/site.conf": "server {\n  ssl_dhparam /etc/dh.pem;\n}\n"}, "site.conf:2"),
])
def test_disproof_checks_find_what_the_scan_cannot(tmp_path: Path, files: dict[str, str], where: str) -> None:
    v = _verdict(_check(_project(tmp_path, {"app.py": "print(1)\n", **files})), NKE)
    assert v["verdict"] == "not_compliant"
    assert any(where in e for e in v["evidence"])
    assert any(d["result"] == "counter_evidence" for d in v["disproof"])


def test_rsa_private_key_file_is_possible_counter_evidence(tmp_path: Path) -> None:
    v = _verdict(_check(_project(tmp_path, {
        "app.py": "print(1)\n", "server.key": "-----BEGIN RSA PRIVATE KEY-----\nMII\n"})), NKE)
    assert v["verdict"] == "unknown"


def test_ml_kem_claim_with_counter_evidence(tmp_path: Path) -> None:
    root = _project(tmp_path, {
        "pq.py": 'import oqs\nkem = oqs.KeyEncapsulation("ML-KEM-768")\nold = "Kyber768"\n',
        "nginx.conf": "ssl_ecdh_curve X25519:secp384r1;\n",
        "requirements.txt": "oqs-python==0.12\n"})
    v = _verdict(_check(root), "uses-ml-kem")
    assert v["verdict"] == "partial"
    assert {d["result"] for d in v["disproof"]} == {"counter_evidence"}
    assert any("oqs-python" in e for e in v["evidence"])


def test_only_kyber_is_not_ml_kem(tmp_path: Path) -> None:
    v = _verdict(_check(_project(tmp_path, {"pq.py": 'alg = "Kyber768"\n'})), "uses-ml-kem")
    assert v["verdict"] == "not_compliant"
    assert "pre-standard Kyber" in v["headline"]


def test_fn_dsa_alone_is_at_most_partly_shown(tmp_path: Path) -> None:
    root = _project(tmp_path, {"sig.py": 'alg = "FN-DSA-512"\n', "package.json": '{"d": {"@noble/post-quantum": "1"}}\n'})
    cbom = _cbom(tmp_path / "x.cdx.json", [_algo("FN-DSA-512", "Falcon", "signature")])
    v = _verdict(_check(root, [cbom]), "uses-pqc-signatures")
    assert v["verdict"] == "partial"
    assert any("FIPS 206" in g["what"] for g in v["missing"])


def test_verified_needs_cbom_scan_and_full_coverage(tmp_path: Path) -> None:
    root = _project(tmp_path, {
        "src/app.py": 'kem = oqs.KeyEncapsulation("ML-KEM-768")\n',
        "requirements.txt": "oqs-python==0.12\n"})
    _cbom(root / "app.cdx.json", [_algo("ML-KEM-768", "ML-KEM", "kem"),
                                  _algo("AES-256-GCM", "AES", "ae")])
    result = _check(root)
    assert result["inputs"]["cbom_sources"]  # discovered in the folder
    assert _verdict(result, NKE)["verdict"] == "verified"
    assert _verdict(result, "uses-ml-kem")["verdict"] == "verified"


def test_unscanned_files_block_verified(tmp_path: Path) -> None:
    root = _project(tmp_path, {"src/app.py": "print(1)\n", "notes.bin": "xx"})
    _cbom(root / "app.cdx.json", [_algo("AES-256-GCM", "AES", "ae")])
    v = _verdict(_check(root), NKE)
    assert v["verdict"] == "partial"
    assert "do not read" in v["missing"][0]["what"] or "not read" in v["missing"][0]["what"]


def test_cbom_key_exchange_is_counter_evidence(tmp_path: Path) -> None:
    root = _project(tmp_path, {"src/app.py": "print(1)\n"})
    _cbom(root / "app.cdx.json", [_algo("X25519", "ECDH", "key-agree")])
    v = _verdict(_check(root), NKE)
    assert v["verdict"] == "not_compliant"
    assert any("(CBOM)" in e for e in v["evidence"])


def test_own_outputs_and_claims_file_are_not_evidence(tmp_path: Path) -> None:
    root = _project(tmp_path, {"app.py": "print(1)\n"})
    assert main(["check", str(root), "--output", str(root / "pqdocket-verdicts.json")]) == 0
    (root / "pqc-report.json").write_text('{"x": "RSA ECDH"}', encoding="utf-8")
    assert _verdict(_check(root), NKE)["verdict"] == "partial"


def test_claims_file_lifecycle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _project(tmp_path, {"pq.py": 'alg = "ML-KEM-768"\n'})
    claims_path = root / CLAIMS_FILE
    assert main(["check", str(root)]) == 0
    first = load_claims(claims_path)
    assert {c.template for c in first} == {NKE, "uses-ml-kem"}
    assert "Saved 2 new claim(s)" in capsys.readouterr().out

    first[1].enabled = False  # user turns a claim off
    save_claims(claims_path, first)
    assert main(["claim", "api.example.com uses hybrid ML-KEM", "--target", str(root)]) == 0
    assert main(["check", str(root)]) == 0
    out = capsys.readouterr().out
    claims = load_claims(claims_path)
    assert len(claims) == 3 and not claims[1].enabled
    assert "uses ML-KEM" not in out.split("Summary")[0].replace("hybrid ML-KEM", "")
    assert "api.example.com:443 negotiates hybrid ML-KEM: Unknown" in out


@pytest.mark.parametrize("text,template,target", [
    ("api.example.com uses hybrid ML-KEM", "negotiates-hybrid-mlkem", "api.example.com:443"),
    ("vpn.example.org:8443 negotiates hybrid PQC", "negotiates-hybrid-mlkem", "vpn.example.org:8443"),
    ("no classical key exchange", NKE, "proj"),
    ("billing-service has no classical key establishment", NKE, "billing-service"),
    ("uses ML-KEM", "uses-ml-kem", "proj"),
    ("signs with post-quantum signatures", "uses-pqc-signatures", "proj"),
])
def test_plain_english_claims(text: str, template: str, target: str) -> None:
    claim = parse_claim(text, "proj")
    assert (claim.template, claim.scope["target"], claim.source) == (template, target, "manual")


def test_unrecognized_claim_lists_supported_ones() -> None:
    with pytest.raises(ClaimError, match="Supported claims"):
        parse_claim("our app is quantum safe", "proj")


def test_merge_keeps_existing_and_adds_new() -> None:
    a, b = parse_claim("uses ML-KEM", "p"), parse_claim("no classical key exchange", "p")
    merged, added = merge([a], [a, b])
    assert [c.id for c in merged] == [a.id, b.id] and added == [b]


def test_broken_claims_file_fails_clearly(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / CLAIMS_FILE).write_text("{not json", encoding="utf-8")
    assert main(["check", str(tmp_path)]) == 2
    assert "pqdocket: claim:" in capsys.readouterr().err


def test_cboms_below_the_top_folder_are_not_auto_imported(tmp_path: Path) -> None:
    root = _project(tmp_path, {"app.py": "print(1)\n"})
    (root / "tests").mkdir()
    _cbom(root / "tests" / "fixture.cdx.json", [_algo("X25519", "ECDH", "key-agree")])
    result = _check(root)
    assert result["inputs"]["cbom_sources"] == []


def test_exclude_globs_leave_files_out(tmp_path: Path) -> None:
    root = _project(tmp_path, {"app.py": "print(1)\n", "tests/test_tls.py": "x = ECDH()\n"})
    ctx = gather(root, [], exclude=set(), exclude_globs=["tests/**"])
    assert evaluate(propose(ctx), ctx)["verdicts"][0]["verdict"] == "partial"
