import base64
import json
import shutil
from pathlib import Path

import jsonschema

from pqdocket.scanner import scan_path

KEYS = Path(__file__).parent / "fixtures" / "keys"
SCHEMA = json.loads((Path(__file__).parents[1] / "schemas" / "scan-report.schema.json").read_text())


def _facts(tmp_path: Path, name: str) -> dict[str, str]:
    shutil.copy(KEYS / name, tmp_path / name)
    report = scan_path(tmp_path)
    jsonschema.validate(report.to_dict(), SCHEMA)
    return {f.rule_id + ":" + f.algorithm_family: f.quantum_relevance for f in report.findings}


def test_rsa_certificate_key_and_signature(tmp_path: Path) -> None:
    facts = _facts(tmp_path, "rsa-cert.pem")
    assert facts == {"PQC-CERT-001:RSA": "vulnerable_to_large_scale_shor",
                     "PQC-CERT-002:RSA (sha256WithRSAEncryption)": "vulnerable_to_large_scale_shor"}


def test_binary_der_certificate_with_curve(tmp_path: Path) -> None:
    facts = _facts(tmp_path, "ec-cert.der")
    assert set(facts) == {"PQC-CERT-001:EC (P-256)", "PQC-CERT-002:ECDSA (ecdsa-with-SHA256)"}


def test_ml_dsa_certificate_is_post_quantum(tmp_path: Path) -> None:
    facts = _facts(tmp_path, "mldsa65-cert.pem")
    assert facts == {"PQC-CERT-001:ML-DSA-65": "standardized_pqc_candidate",
                     "PQC-CERT-002:ML-DSA-65": "standardized_pqc_candidate"}


def test_public_keys(tmp_path: Path) -> None:
    assert _facts(tmp_path, "ed25519-pub.pem") == {"PQC-PKEY-001:Ed25519": "vulnerable_to_large_scale_shor"}
    assert _facts(tmp_path, "mlkem768-pub.pem")["PQC-PKEY-001:ML-KEM-768"] == "standardized_pqc_candidate"


def test_ssh_public_key_line(tmp_path: Path) -> None:
    assert _facts(tmp_path, "id_ed25519.pub") == {"PQC-SSH-001:Ed25519": "vulnerable_to_large_scale_shor"}


def _pkcs8(oid_der: bytes, secret: bytes) -> str:
    algid = b"\x30" + bytes([len(oid_der)]) + oid_der
    octet = b"\x04" + bytes([len(secret)]) + secret
    body = b"\x02\x01\x00" + algid + octet
    der = b"\x30" + bytes([len(body)]) + body
    return "-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PRIVATE KEY-----\n"


def test_private_key_algorithm_read_and_key_bytes_never_reported(tmp_path: Path) -> None:
    # Fake PKCS#8 Ed25519 key whose base64 contains "+RSA", which the lexical rules would match.
    secret = base64.b64decode("AAAA+RSAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    pem = _pkcs8(b"\x06\x03\x2b\x65\x70", secret)
    (tmp_path / "server.key").write_text(pem, encoding="utf-8")
    report = scan_path(tmp_path)
    assert [(f.rule_id, f.algorithm_family) for f in report.findings] == [("PQC-PKEY-001", "Ed25519")]
    dumped = json.dumps(report.to_dict())
    assert pem.splitlines()[1] not in dumped
    assert "contents not shown" in dumped


def test_pem_inside_a_code_file(tmp_path: Path) -> None:
    pem = (KEYS / "rsa-cert.pem").read_text()
    (tmp_path / "config.py").write_text(f'CERT = """\n{pem}"""\nalg = "ECDSA"\n', encoding="utf-8")
    report = scan_path(tmp_path)
    rules = sorted(f.rule_id for f in report.findings)
    assert rules == ["PQC-CERT-001", "PQC-CERT-002", "PQC-SIG-001"]
    assert all(len(f.evidence.excerpt) < 80 for f in report.findings)


def test_build_and_deploy_files_are_scanned(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("RUN openssl genrsa -out k.pem 2048\n", encoding="utf-8")
    (tmp_path / "Makefile").write_text("keys:\n\tssh-keygen -t ecdsa\n", encoding="utf-8")
    (tmp_path / "app.service").write_text("Environment=JWT_ALG=RS256\n", encoding="utf-8")
    report = scan_path(tmp_path)
    assert report.summary.files_scanned == 3
    assert {f.evidence.path for f in report.findings} == {"Dockerfile", "Makefile", "app.service"}


def test_env_values_are_hidden(tmp_path: Path) -> None:
    (tmp_path / ".env.production").write_text("JWT_ALGORITHM=RS256\nSIGNING_KEY=ECDSA-topsecret-123\n",
                                              encoding="utf-8")
    report = scan_path(tmp_path)
    excerpts = {f.evidence.excerpt for f in report.findings}
    assert excerpts == {"JWT_ALGORITHM= <value hidden>", "SIGNING_KEY= <value hidden>"}
    assert "topsecret" not in json.dumps(report.to_dict())


def test_truncated_or_garbage_pem_is_safe(tmp_path: Path) -> None:
    (tmp_path / "a.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB+RSAxxxx\n", encoding="utf-8")
    (tmp_path / "b.pem").write_text("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
                                    encoding="utf-8")
    (tmp_path / "c.der").write_bytes(b"\x30\x84\xff\xff\xff\xff")
    report = scan_path(tmp_path)
    assert report.findings == []
    assert report.summary.files_scanned == 2 and report.summary.files_skipped == 1


def test_unterminated_block_tail_is_hidden(tmp_path: Path) -> None:
    (tmp_path / "x.pem").write_text("-----BEGIN PRIVATE KEY-----\n" + "A" * 64 + "\nQQ+RSA\n", encoding="utf-8")
    assert scan_path(tmp_path).findings == []


def test_many_begin_lines_scan_quickly(tmp_path: Path) -> None:
    import time
    (tmp_path / "x.pem").write_text("-----BEGIN A-----\n" * 50000, encoding="utf-8")
    started = time.monotonic()
    scan_path(tmp_path)
    assert time.monotonic() - started < 5
