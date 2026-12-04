"""Lexical indicators only: matches do not prove runtime use."""
from dataclasses import dataclass
import re

@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    category: str
    algorithm_family: str
    quantum_relevance: str
    severity: str
    rationale: str
    remediation_hint: str

RULES = (
    Rule("PQC-KEYEX-001", "RSA reference", re.compile(r"\bRSA(?:_|\b|[0-9])", re.I),
         "public_key", "RSA", "vulnerable_to_large_scale_shor", "high",
         "RSA relies on integer factorization and is quantum-vulnerable under Shor's algorithm.",
         "Trace RSA use by operation: key transport, signatures, certificates, or legacy compatibility."),
    Rule("PQC-SIG-001", "ECDSA reference", re.compile(r"\bECDSA\b|\bsecp(?:256|384|521)r1\b", re.I),
         "signature", "ECDSA", "vulnerable_to_large_scale_shor", "high",
         "ECDSA relies on elliptic-curve discrete logarithms.",
         "Inventory signing, certificate, code-signing, and identity use."),
    Rule("PQC-KEYEX-002", "ECDH reference", re.compile(r"\bECDH\b|\bX25519\b|\bX448\b", re.I),
         "key_establishment", "ECDH", "vulnerable_to_large_scale_shor", "high",
         "Elliptic-curve Diffie-Hellman is quantum-vulnerable under Shor's algorithm.",
         "Trace negotiated key exchange and assess ML-KEM integration and hybrid transition requirements."),
    Rule("PQC-SIG-002", "EdDSA reference", re.compile(r"\bEd(?:25519|448|DSA)\b", re.I),
         "signature", "EdDSA", "vulnerable_to_large_scale_shor", "high",
         "EdDSA uses elliptic-curve discrete-logarithm security.",
         "Identify signing and verification paths; assess post-quantum signature migration."),
    Rule("PQC-SIG-003", "DSA reference", re.compile(r"(?<![A-Za-z0-9_])DSA(?![A-Za-z0-9_])"),
         "signature", "DSA", "vulnerable_to_large_scale_shor", "high",
         "Finite-field discrete-logarithm DSA is quantum-vulnerable.",
         "Confirm this is a cryptographic primitive and not an unrelated identifier."),
    Rule("PQC-KEM-001", "ML-KEM reference", re.compile(r"\bML[-_]?KEM(?:[-_]?(?:512|768|1024))?\b", re.I),
         "key_encapsulation", "ML-KEM", "standardized_pqc_candidate", "info",
         "ML-KEM is standardized in NIST FIPS 203; a name match does not prove correct use.",
         "Verify provider, version, parameter set, key lifecycle, protocol integration, and interoperability."),
    Rule("PQC-SIG-004", "ML-DSA reference", re.compile(r"\bML[-_]?DSA(?:[-_]?(?:44|65|87))?\b", re.I),
         "signature", "ML-DSA", "standardized_pqc_candidate", "info",
         "ML-DSA is standardized in NIST FIPS 204; a name match does not prove correct use.",
         "Verify provider, parameter set, signing path, verification path, and interoperability."),
    Rule("PQC-SIG-005", "SLH-DSA reference", re.compile(r"\bSLH[-_]?DSA\b", re.I),
         "signature", "SLH-DSA", "standardized_pqc_candidate", "info",
         "SLH-DSA is standardized in NIST FIPS 205; a name match does not prove correct use.",
         "Verify provider, parameter set, signature constraints, performance, and interoperability."),
    Rule("PQC-SYM-001", "AES reference", re.compile(r"\bAES(?:[-_]?(?:128|192|256))?\b", re.I),
         "symmetric_encryption", "AES", "quantum_security_margin_assessment", "info",
         "Grover affects generic search complexity; AES is not broken by Shor's algorithm.",
         "Record key size, mode, nonce handling, and data lifetime; assess the symmetric security margin."),
    Rule("PQC-HASH-001", "SHA family reference", re.compile(r"\bSHA[-_]?(?:1|224|256|384|512|3)\b", re.I),
         "hash", "SHA family", "quantum_security_margin_assessment", "info",
         "Hash functions require a distinct quantum security-margin assessment.",
         "Record digest construction and security purpose; do not equate hash exposure with RSA exposure."),
)

def rules_for_line(line: str) -> list[Rule]:
    return [rule for rule in RULES if rule.pattern.search(line)]
