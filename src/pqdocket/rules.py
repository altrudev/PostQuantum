# SPDX-License-Identifier: Apache-2.0
"""Lexical indicators only: matches do not prove runtime use."""
import re
import unicodedata
from dataclasses import dataclass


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


SHOR = "vulnerable_to_large_scale_shor"
PQC = "standardized_pqc_candidate"

# Word edges are written out as "no letter or digit here": a regex word boundary counts "_" as part of a
# word, so it would miss ECDH_compute_key, EVP_PKEY_X25519 and TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.

RULES = (
    Rule("PQC-KEYEX-001", "RSA reference",
         re.compile(r"(?i:(?:(?<![A-Za-z0-9])|(?<=with))RSA(?:(?![A-Za-z0-9])|[0-9]|(?=Public|Private|Key|OAEP|PSS|Padding)))"
                    r"|(?i:\bRSA(?:SSA|ES)\b|\b(?:RS|PS)(?:256|384|512)\b)|(?<=[a-z])RSA(?=[A-Z][a-z]|[^A-Za-z]|$)"),
         "public_key", "RSA", SHOR, "high",
         "RSA relies on integer factorization and is quantum-vulnerable under Shor's algorithm.",
         "Trace RSA use by operation: key transport, signatures, certificates, JWT, or legacy "
         "compatibility."),
    Rule("PQC-SIG-001", "ECDSA reference",
         re.compile(r"(?i:(?:(?<![A-Za-z0-9])|(?<=with))ECDSA(?![A-Za-z0-9])|\bES(?:256K?|384|512)\b)"
                    r"|(?<=[a-z])ECDSA(?=[A-Z][a-z]|[^A-Za-z]|$)|(?<![A-Za-z0-9])ECDSA(?=[A-Z][a-z])"),
         "signature", "ECDSA", SHOR, "high",
         "ECDSA relies on elliptic-curve discrete logarithms.",
         "Inventory signing, certificate, JWT, code-signing, and identity use."),
    Rule("PQC-KEYEX-002", "ECDH reference", re.compile(r"(?i:(?<![A-Za-z0-9])ECDHE?(?![A-Za-z0-9]))|(?<=[a-z])ECDHE?(?=[A-Z][a-z]|[^A-Za-z]|$)"
                    r"|(?<![A-Za-z0-9])ecdhe?(?=[A-Z])|(?<=[a-z])X(?:25519|448)(?![0-9])|(?i:\becies\b)|\bgetecdh\b|(?<=_)25519(?=_)"
                    r"|(?<![A-Za-z0-9])ECDHE?(?=[A-Z][a-z])|(?i:EC[-_]?Diffie[-_ ]?Hellman)"
                    r"|(?i:(?<![A-Za-z0-9])X(?:25519|448)(?![0-9]|[-_]?(?:ML-?KEM|Kyber)))"
                    r"|(?i:\bcurve25519-sha256\b)|Curve25519\.KeyAgreement|[\"']XDH[\"']"
                    r"|(?<![A-Za-z0-9])crypto_(?:box|kx|scalarmult(?!_ed25519))(?![a-z])|\bnacl\.(?:box|public)\b"),
         "key_establishment", "ECDH", SHOR, "high",
         "Elliptic-curve Diffie-Hellman is quantum-vulnerable under Shor's algorithm.",
         "Trace negotiated key exchange and assess ML-KEM integration and hybrid transition "
         "requirements."),
    Rule("PQC-KEYEX-003", "Finite-field Diffie-Hellman reference",
         re.compile(r"(?i:(?<!EC)(?<!EC[-_])Diffie[-_ ]?Hellman|\bffdhe(?:2048|3072|4096|6144|8192)\b"
                    r"|\bdh\.generate_parameters\b|\bDHParameterNumbers\b|(?<![A-Za-z0-9])EVP_PKEY_DHX?(?![A-Za-z0-9])"
                    r"|getInstance\(\s*[\"']DH[\"'])|(?<![A-Za-z0-9])DHE(?![A-Za-z0-9])|(?<![A-Za-z0-9])TLS_DH_"
                    r"|(?<![A-Za-z0-9])DH(?:_(?:compute|generate|new|get|set|check|free|size)|-(?:RSA|DSS))(?![a-z])"),
         "key_establishment", "DH", SHOR, "high",
         "Finite-field Diffie-Hellman relies on discrete logarithms and is quantum-vulnerable.",
         "Trace negotiated groups and key exchange; plan ML-KEM or hybrid replacement."),
    Rule("PQC-EC-001", "Elliptic-curve parameter reference",
         re.compile(r"(?<![A-Za-z0-9])(?:secp(?:256|384|521)r1|secp256k1|prime256v1|brainpoolP[0-9]{3}[rt]1"
                    r"|(?:Curve)?P[-_]?(?:256|384|521)|curve(?:25519|448))(?![A-Za-z0-9])"
                    r"|getInstance\(\s*[\"']EC[\"']|(?<![A-Za-z0-9])EVP_PKEY_EC(?![A-Za-z0-9])|\bEC_KEY_", re.IGNORECASE),
         "public_key", "Elliptic curve", SHOR, "high",
         "A named classical curve indicates ECDH or ECDSA, both quantum-vulnerable.",
         "Determine whether the curve is used for key establishment or signatures."),
    Rule("PQC-KEYEX-004", "Key agreement call",
         re.compile(r"(?<![A-Za-z0-9])KeyAgreement(?![A-Za-z])|\b(?:EVP_PKEY|openssl_pkey)_derive(?![A-Za-z0-9])"
                    r"|(?<![A-Za-z0-9_])DH(?![A-Za-z0-9_])|(?<=[a-z])DH(?![A-Za-z0-9_])|\bEC_POINT_mul\b"
                    r"|(?<![A-Za-z0-9])(?:MQV|ECMQV|SM2)(?![A-Za-z0-9])|\bpkeyutl\b.{0,512}-derive\b"
                    r"|(?i:\bWireGuard\b|\belgamal\b)"),
         "public_key", "Key agreement", SHOR, "high",
         "A key-agreement call or product; almost all are classical, but the algorithm is not on this line.",
         "Find which algorithm the call uses; plan ML-KEM or a hybrid if it is DH, ECDH or X25519."),
    Rule("PQC-SIG-002", "EdDSA reference", re.compile(r"(?<![A-Za-z0-9])Ed(?:(?:25519|448)(?![0-9])|DSA(?![A-Za-z0-9]))", re.IGNORECASE),
         "signature", "EdDSA", SHOR, "high",
         "EdDSA uses elliptic-curve discrete-logarithm security.",
         "Identify signing and verification paths; assess post-quantum signature migration."),
    Rule("PQC-SIG-003", "DSA reference",
         re.compile(r"(?:(?<![A-Za-z0-9_])|(?<=with)|(?<=WITH))(?<!ML[-_])(?<!SLH[-_])(?<!FN[-_])DSA(?![A-Za-z0-9_])"),
         "signature", "DSA", SHOR, "high",
         "Finite-field discrete-logarithm DSA is quantum-vulnerable.",
         "Confirm this is a cryptographic primitive and not an unrelated identifier."),
    Rule("PQC-KEM-001", "ML-KEM reference",
         re.compile(r"\bML[-_]?KEM(?:[-_]?(?:512|768|1024))?\b", re.IGNORECASE),
         "key_encapsulation", "ML-KEM", PQC, "info",
         "ML-KEM is standardized in NIST FIPS 203; a name match does not prove correct use.",
         "Verify provider, version, parameter set, key lifecycle, protocol integration, and "
         "interoperability."),
    Rule("PQC-HYB-001", "Hybrid ML-KEM key exchange reference",
         re.compile(r"\b(?:X25519|SecP256r1|SecP384r1)[-_]?MLKEM(?:768|1024)\b", re.IGNORECASE),
         "key_establishment", "Hybrid ECDH + ML-KEM", "hybrid_pqc", "info",
         "Hybrid groups combine classical ECDH with ML-KEM (FIPS 203); a name match does not "
         "prove the group is negotiated.",
         "Confirm the hybrid group is offered and negotiated by both peers, and record fallback "
         "behavior."),
    Rule("PQC-KEM-002", "Kyber (pre-standard) reference",
         re.compile(r"\bKyber(?:512|768|1024)?\b|\bX25519Kyber768(?:Draft00)?\b", re.IGNORECASE),
         "key_encapsulation", "Kyber", "pre_standard_pqc", "medium",
         "Round-3 Kyber predates FIPS 203 and is not wire-compatible with ML-KEM.",
         "Migrate to ML-KEM (FIPS 203) or X25519MLKEM768; check provider version."),
    Rule("PQC-SIG-004", "ML-DSA reference",
         re.compile(r"\bML[-_]?DSA(?:[-_]?(?:44|65|87))?\b", re.IGNORECASE),
         "signature", "ML-DSA", PQC, "info",
         "ML-DSA is standardized in NIST FIPS 204; a name match does not prove correct use.",
         "Verify provider, parameter set, signing path, verification path, and interoperability."),
    Rule("PQC-SIG-007", "Dilithium (pre-standard) reference",
         re.compile(r"\bDilithium[2-5]?\b", re.IGNORECASE),
         "signature", "Dilithium", "pre_standard_pqc", "medium",
         "Round-3 Dilithium predates FIPS 204 and is not interoperable with ML-DSA.",
         "Migrate to ML-DSA (FIPS 204); check provider version and key/signature formats."),
    Rule("PQC-SIG-005", "SLH-DSA reference", re.compile(r"\bSLH[-_]?DSA\b", re.IGNORECASE),
         "signature", "SLH-DSA", PQC, "info",
         "SLH-DSA is standardized in NIST FIPS 205; a name match does not prove correct use.",
         "Verify provider, parameter set, signature constraints, performance, and "
         "interoperability."),
    Rule("PQC-SIG-006", "FN-DSA reference",
         re.compile(r"\bFN[-_]?DSA(?:[-_]?(?:512|1024))?\b|\bFalcon[-_]?(?:512|1024)\b", re.IGNORECASE),
         "signature", "FN-DSA", "draft_pqc_standard", "info",
         "FN-DSA (Falcon) is being specified as NIST FIPS 206 and is not yet a final standard.",
         "Track FIPS 206 status; confirm provider version and avoid production reliance until "
         "final."),
    # Gaps between command words are bounded (.{0,512}): an unbounded .* made a long hostile line quadratic.
    Rule("PQC-GEN-001", "RSA key generation command",
         re.compile(r"\bopenssl\s+genrsa\b|\bgenpkey\b.{0,512}-algorithm\s+RSA\b|\bssh-keygen\b.{0,512}-t\s*rsa\b",
                    re.IGNORECASE),
         "public_key", "RSA", SHOR, "high",
         "A build or deploy step creates RSA keys, so they are made wherever this runs.",
         "Find where the generated key is used; plan ML-DSA/ML-KEM or hybrid keys for that use."),
    Rule("PQC-GEN-002", "Elliptic-curve key generation command",
         re.compile(r"\bopenssl\s+ecparam\b|\bgenpkey\b.{0,512}-algorithm\s+(?:EC|ED25519|ED448|X25519|X448)\b"
                    r"|\bssh-keygen\b.{0,512}-t\s*(?:ecdsa|ed25519|dsa)\b", re.IGNORECASE),
         "public_key", "Elliptic curve", SHOR, "high",
         "A build or deploy step creates elliptic-curve (or DSA) keys.",
         "Find where the generated key is used; plan a post-quantum or hybrid replacement."),
    Rule("PQC-GEN-003", "Diffie-Hellman parameter generation",
         re.compile(r"\bopenssl\s+dhparam\b|\bgenpkey\b.{0,512}-algorithm\s+DHX?\b|\bssl_dhparam\b", re.IGNORECASE),
         "key_establishment", "DH", SHOR, "high",
         "Finite-field DH parameters mean classical DH key exchange is configured.",
         "Prefer hybrid ML-KEM groups (e.g. X25519MLKEM768) in TLS configuration."),
    Rule("PQC-SYM-001", "AES reference", re.compile(r"\bAES(?:[-_]?(?:128|192|256))?\b", re.IGNORECASE),
         "symmetric_encryption", "AES", "quantum_security_margin_assessment", "info",
         "Grover affects generic search complexity; AES is not broken by Shor's algorithm.",
         "Record key size, mode, nonce handling, and data lifetime; assess the symmetric "
         "security margin."),
    Rule("PQC-HASH-001", "SHA family reference",
         re.compile(r"\bSHA[-_]?(?:1|224|256|384|512|3)\b|\bSHA[-_]?2[-_](?:224|256|384|512)\b",
                    re.IGNORECASE),
         "hash", "SHA family", "quantum_security_margin_assessment", "info",
         "Hash functions require a distinct quantum security-margin assessment.",
         "Record digest construction and security purpose; do not equate hash exposure with RSA "
         "exposure."),
)


class _PlainLetters(dict[int, str]):
    """Look-alike forms of ASCII letters and digits; every other character stays as it is."""
    def __missing__(self, code: int) -> str:
        char = chr(code)
        form = unicodedata.normalize("NFKC", char)
        self[code] = form if form.isascii() and len(form) <= 4 else char
        return self[code]


_PLAIN_LETTERS = _PlainLetters()


def rules_for_line(line: str) -> list[Rule]:
    if not line.isascii():  # full-width and other look-alike forms that languages read as plain letters
        line = line.translate(_PLAIN_LETTERS)
    return [rule for rule in RULES if rule.pattern.search(line)]
