from pqcheck.rules import rules_for_line

def ids(line):
    return {r.rule_id for r in rules_for_line(line)}

def test_rsa_detected():
    assert "PQC-KEYEX-001" in ids("key = RSA.generate(3072)")

def test_x25519_detected():
    assert "PQC-KEYEX-002" in ids("curve = X25519")

def test_ml_kem_detected():
    assert "PQC-KEM-001" in ids("algorithm = ML-KEM-768")

def test_aes_is_not_shor_classified():
    aes = next(r for r in rules_for_line("cipher = AES-256-GCM") if r.rule_id == "PQC-SYM-001")
    assert aes.quantum_relevance == "quantum_security_margin_assessment"
    assert aes.severity == "info"

def test_unrelated_identifier_does_not_match():
    assert not rules_for_line("parse_user_data = True")
