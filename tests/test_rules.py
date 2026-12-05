import pytest

from pqdocket.rules import rules_for_line


def ids(line: str) -> set[str]:
    return {r.rule_id for r in rules_for_line(line)}


def test_rsa_detected() -> None:
    assert "PQC-KEYEX-001" in ids("key = RSA.generate(3072)")


def test_x25519_detected() -> None:
    assert "PQC-KEYEX-002" in ids("curve = X25519")


def test_ml_kem_detected() -> None:
    assert "PQC-KEM-001" in ids("algorithm = ML-KEM-768")


def test_aes_is_not_shor_classified() -> None:
    aes = next(r for r in rules_for_line("cipher = AES-256-GCM") if r.rule_id == "PQC-SYM-001")
    assert aes.quantum_relevance == "quantum_security_margin_assessment"
    assert aes.severity == "info"


def test_unrelated_identifier_does_not_match() -> None:
    assert not rules_for_line("parse_user_data = True")


# Post-quantum signature names must never be reported as classical DSA.
@pytest.mark.parametrize("line", [
    "alg = ML-DSA-65", "alg = ML_DSA_87", "alg = SLH-DSA-SHAKE-128s", "alg = FN-DSA-512",
])
def test_pqc_signatures_are_not_classical_dsa(line: str) -> None:
    assert "PQC-SIG-003" not in ids(line)


def test_classical_dsa_still_detected() -> None:
    assert "PQC-SIG-003" in ids("key = DSA.generate(2048)")


def test_fn_dsa_detected_as_draft_standard() -> None:
    rule = next(r for r in rules_for_line("FN-DSA-512") if r.rule_id == "PQC-SIG-006")
    assert rule.quantum_relevance == "draft_pqc_standard"


@pytest.mark.parametrize("line", ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"])
def test_hybrid_key_exchange_detected(line: str) -> None:
    found = ids(line)
    assert "PQC-HYB-001" in found
    assert "PQC-KEYEX-002" not in found  # hybrid is the migration target, not a classical finding
    hybrid = next(r for r in rules_for_line(line) if r.rule_id == "PQC-HYB-001")
    assert hybrid.quantum_relevance == "hybrid_pqc"


@pytest.mark.parametrize("line,rule_id", [
    ("Kyber768", "PQC-KEM-002"),
    ("X25519Kyber768Draft00", "PQC-KEM-002"),
    ("Dilithium3", "PQC-SIG-007"),
])
def test_pre_standard_pqc_names_detected(line: str, rule_id: str) -> None:
    assert rule_id in ids(line)


@pytest.mark.parametrize("line,rule_id", [
    ("algorithm='RS256'", "PQC-KEYEX-001"),
    ("algorithm='PS384'", "PQC-KEYEX-001"),
    ("{name: 'RSASSA-PKCS1-v1_5'}", "PQC-KEYEX-001"),
    ("{ algorithm: 'ES256' }", "PQC-SIG-001"),
    ("ES256K", "PQC-SIG-001"),
    ("ECDHE-RSA-AES128-GCM-SHA256", "PQC-KEYEX-002"),
    ("dh.generate_parameters(generator=2, key_size=2048)", "PQC-KEYEX-003"),
    ("DHE-RSA-AES256-SHA", "PQC-KEYEX-003"),
    ("groups = ffdhe2048", "PQC-KEYEX-003"),
    ("Diffie-Hellman", "PQC-KEYEX-003"),
    ("curve = secp256k1", "PQC-EC-001"),
    ("namedCurve: 'P-256'", "PQC-EC-001"),
    ("ec.generate_private_key(ec.SECP256R1())", "PQC-EC-001"),
    ("hash = SHA2-256", "PQC-HASH-001"),
    ('Signature.getInstance("SHA256withRSA")', "PQC-KEYEX-001"),
    ('Signature.getInstance("SHA384withECDSA")', "PQC-SIG-001"),
    ('Signature.getInstance("SHA1withDSA")', "PQC-SIG-003"),
    ("RSAPublicKey pub = (RSAPublicKey) kp.getPublic();", "PQC-KEYEX-001"),
])
def test_common_real_world_signals(line: str, rule_id: str) -> None:
    assert rule_id in ids(line)


def test_ecdhe_is_not_finite_field_dh() -> None:
    assert "PQC-KEYEX-003" not in ids("ECDHE-ECDSA-AES128-GCM-SHA256")


@pytest.mark.parametrize("line", [
    "aesthetic = True", "commit_sha1 = x", "PARSA_CONFIG = 1", "PS4 = console", "P-2560 part",
    "withdrawal = 3", "bandwidthRSAC = 1",
])
def test_lookalikes_do_not_match(line: str) -> None:
    assert not rules_for_line(line)
