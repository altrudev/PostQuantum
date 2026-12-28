# SPDX-License-Identifier: Apache-2.0
"""Quantum-relevance classification for imported cryptographic assets.

Order of evidence: CycloneDX 1.7 algorithmFamily, then known weak names, then
pqdocket's lexical rules on the asset name and parameter set. Anything that
cannot be classified is "unknown" and is never treated as safe.
"""
from __future__ import annotations

import re

from .rules import rules_for_line

SHOR = "vulnerable_to_large_scale_shor"
PQC = "standardized_pqc_candidate"
DRAFT = "draft_pqc_standard"
PRE = "pre_standard_pqc"
OTHER_PQC = "pqc_not_nist_standardized"
HYBRID = "hybrid_pqc"
WEAK = "classically_weak"
MARGIN = "quantum_security_margin_assessment"
UNKNOWN = "unknown"

RELEVANCE_VALUES = (SHOR, PQC, DRAFT, PRE, OTHER_PQC, HYBRID, WEAK, MARGIN, UNKNOWN)

# When several signals apply (e.g. "SHA256withRSA"), the asset takes the most
# migration-relevant one: an RSA signature over SHA-256 is an RSA problem.
PRIORITY = {HYBRID: 0, PQC: 1, DRAFT: 2, PRE: 3, OTHER_PQC: 4, SHOR: 5, WEAK: 6, MARGIN: 7,
            UNKNOWN: 8}

# CycloneDX 1.7 algorithmFamiliesEnum (cryptography-defs.schema.json).
FAMILIES: dict[str, str] = {
    **dict.fromkeys(("RSAES-OAEP", "RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS", "DSA", "ECDH",
                     "ECDSA", "ECIES", "EdDSA", "ElGamal", "FFDH", "MQV", "SM2", "SM9", "BLS",
                     "X3DH", "SPAKE2", "SPAKE2PLUS", "J-PAKE", "SRP", "OPAQUE"), SHOR),
    **dict.fromkeys(("ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS"), PQC),
    **dict.fromkeys(("Falcon", "HQC"), DRAFT),
    **dict.fromkeys(("BIKE", "Classic-McEliece", "FrodoKEM"), OTHER_PQC),
    "Composite-ML-DSA": HYBRID,
    **dict.fromkeys(("DES", "3DES", "MD2", "MD4", "MD5", "SHA-1", "RC2", "RC4", "A5/1", "A5/2",
                     "Skipjack", "CMEA"), WEAK),
    **dict.fromkeys(("AES", "ARIA", "Argon2", "Ascon", "BLAKE2", "BLAKE3", "Blowfish", "CAMELLIA",
                     "CAST5", "CAST6", "CMAC", "CTR_DRBG", "ChaCha", "ChaCha20", "Fortuna", "HC",
                     "HKDF", "HMAC", "HMAC_DRBG", "Hash_DRBG", "IDEA", "IKE-PRF", "MILENAGE",
                     "PBES1", "PBES2", "PBKDF1", "PBKDF2", "PBMAC1", "Poly1305", "RABBIT", "RC5",
                     "RC6", "RIPEMD", "SEED", "SHA-2", "SHA-3", "SM3", "SM4", "SNOW3G", "SP800-108",
                     "Salsa20", "Serpent", "SipHash", "TUAK", "Twofish", "UMAC", "Whirlpool",
                     "Yarrow", "ZUC", "bcrypt", "scrypt", "yescrypt", "3GPP-XOR"), MARGIN),
    # GOST and HPKE cover both classical and other constructions: not decidable by family.
    **dict.fromkeys(("GOST", "HPKE"), UNKNOWN),
}

_WEAK_NAMES = re.compile(
    r"^(?:MD[245]|SHA-?1|SHA1PRNG|DES|DESEDE|3DES|TRIPLEDES|TDEA|RC[24]|ARCFOUR|A5/[12])"
    r"(?:[-_/].*)?$", re.IGNORECASE)
_SHA1_WITH = re.compile(r"^SHA-?1WITH", re.IGNORECASE)
# Bare key-type names used by JCA and CBOM generators for classical public-key material.
_CLASSICAL_KEY_NAMES = re.compile(r"^(?:EC|ECC|DH|DIFFIEHELLMAN|XDH|X25519|X448)$", re.IGNORECASE)
_SYMMETRIC_NAMES = re.compile(r"^(?:HMAC|MGF1|PBKDF2?|HKDF|CMAC|GMAC|POLY1305|KMAC)", re.IGNORECASE)
_MARGIN_PRIMITIVES = {"hash", "mac", "kdf", "drbg", "block-cipher", "stream-cipher", "ae", "xof",
                      "key-wrap"}


_FAMILIES_FOLDED = {name.lower(): relevance for name, relevance in FAMILIES.items()}


def classify(family: str | None, name: str, parameter_set: str | None = None,
             primitive: str | None = None) -> tuple[str, str]:
    """Return (quantum_relevance, basis) for one algorithm-like asset."""
    if family:
        known = _FAMILIES_FOLDED.get(family.strip().lower())
        if known is not None:
            return known, f"algorithmFamily:{family}"
        return UNKNOWN, f"algorithmFamily:{family} (not recognized)"
    if _CLASSICAL_KEY_NAMES.match(name.strip()):
        return SHOR, f"name:{name}"
    # Split JCA-style names so "SHA512withRSA" is read as "SHA512 with RSA".
    spaced = re.sub(r"(?i)with", " with ", name)
    text = " ".join(part for part in (spaced, parameter_set or "") if part).strip()
    found = {rule.quantum_relevance: rule.rule_id for rule in rules_for_line(text)}
    if _WEAK_NAMES.match(name.strip()) and not found.keys() - {MARGIN}:
        return WEAK, f"name:{name}"
    if found:
        best = min(found, key=lambda r: PRIORITY.get(_normalize(r), 99))
        relevance = _normalize(best)
        # SHA-1 inside a signature name (SHA1withRSA) still leaves RSA as the quantum issue.
        if relevance == MARGIN and _SHA1_WITH.match(name):
            relevance = WEAK
        return relevance, f"rule:{found[best]}"
    if _SYMMETRIC_NAMES.match(name.strip()):
        return MARGIN, f"name:{name}"
    if primitive in _MARGIN_PRIMITIVES:
        return MARGIN, f"primitive:{primitive}"
    return UNKNOWN, "no recognized family or name"


def worst(relevances: list[str]) -> str:
    """Most migration-relevant value in a list (for protocols, certificates, keys)."""
    known = [r for r in relevances if r != UNKNOWN]
    if not known:
        return UNKNOWN
    # For a composite asset, any classical public-key part makes the whole asset vulnerable.
    if SHOR in known:
        return SHOR
    return min(known, key=lambda r: PRIORITY.get(r, 99))


def _normalize(rule_relevance: str) -> str:
    return rule_relevance if rule_relevance in PRIORITY else UNKNOWN
