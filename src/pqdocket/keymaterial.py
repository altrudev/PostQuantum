# SPDX-License-Identifier: Apache-2.0
"""Read the algorithm out of certificates, keys and SSH key lines.

Unlike the lexical rules, this parses the structure (PEM, DER, OpenSSH), so the algorithm is
known, not guessed. Key bytes are never copied into a report: evidence shows only the PEM label
or the SSH key type. Standard library only.
"""
from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from dataclasses import dataclass

from .rules import RULES, rules_for_line

SHOR = "vulnerable_to_large_scale_shor"
PQC = "standardized_pqc_candidate"

# OID -> (family, category, relevance)
KEY_OIDS: dict[str, tuple[str, str, str]] = {
    "1.2.840.113549.1.1.1": ("RSA", "public_key", SHOR),
    "1.2.840.113549.1.1.10": ("RSA-PSS", "public_key", SHOR),
    "1.2.840.10045.2.1": ("EC", "public_key", SHOR),
    "1.2.840.10040.4.1": ("DSA", "signature", SHOR),
    "1.2.840.113549.1.3.1": ("DH", "key_establishment", SHOR),
    "1.2.840.10046.2.1": ("DH", "key_establishment", SHOR),
    "1.3.101.110": ("X25519", "key_establishment", SHOR),
    "1.3.101.111": ("X448", "key_establishment", SHOR),
    "1.3.101.112": ("Ed25519", "signature", SHOR),
    "1.3.101.113": ("Ed448", "signature", SHOR),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "signature", PQC),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "signature", PQC),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "signature", PQC),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "key_encapsulation", PQC),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "key_encapsulation", PQC),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "key_encapsulation", PQC),
}
KEY_OIDS.update({f"2.16.840.1.101.3.4.3.{n}": (f"SLH-DSA ({n})", "signature", PQC) for n in range(20, 32)})

SIG_OIDS: dict[str, tuple[str, str]] = {
    "1.2.840.113549.1.1.4": ("RSA (md5WithRSAEncryption)", SHOR),
    "1.2.840.113549.1.1.5": ("RSA (sha1WithRSAEncryption)", SHOR),
    "1.2.840.113549.1.1.10": ("RSA-PSS", SHOR),
    "1.2.840.113549.1.1.11": ("RSA (sha256WithRSAEncryption)", SHOR),
    "1.2.840.113549.1.1.12": ("RSA (sha384WithRSAEncryption)", SHOR),
    "1.2.840.113549.1.1.13": ("RSA (sha512WithRSAEncryption)", SHOR),
    "1.2.840.10045.4.1": ("ECDSA (ecdsa-with-SHA1)", SHOR),
    "1.2.840.10045.4.3.2": ("ECDSA (ecdsa-with-SHA256)", SHOR),
    "1.2.840.10045.4.3.3": ("ECDSA (ecdsa-with-SHA384)", SHOR),
    "1.2.840.10045.4.3.4": ("ECDSA (ecdsa-with-SHA512)", SHOR),
    "1.2.840.10040.4.3": ("DSA (dsa-with-SHA1)", SHOR),
    "2.16.840.1.101.3.4.3.2": ("DSA (dsa-with-SHA256)", SHOR),
    "1.3.101.112": ("Ed25519", SHOR),
    "1.3.101.113": ("Ed448", SHOR),
}
SIG_OIDS.update({oid: (fam, rel) for oid, (fam, cat, rel) in KEY_OIDS.items() if cat == "signature"
                 and fam.startswith(("ML-DSA", "SLH-DSA"))})

CURVES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
          "1.3.132.0.10": "secp256k1", "1.2.840.10045.3.1.1": "P-192"}

SSH_TYPES = {
    "ssh-rsa": ("RSA", "public_key", SHOR), "ssh-dss": ("DSA", "signature", SHOR),
    "ssh-ed25519": ("Ed25519", "signature", SHOR), "ssh-ed448": ("Ed448", "signature", SHOR),
    "ecdsa-sha2-nistp256": ("ECDSA (P-256)", "signature", SHOR),
    "ecdsa-sha2-nistp384": ("ECDSA (P-384)", "signature", SHOR),
    "ecdsa-sha2-nistp521": ("ECDSA (P-521)", "signature", SHOR),
    "sk-ssh-ed25519@openssh.com": ("Ed25519 (security key)", "signature", SHOR),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA P-256 (security key)", "signature", SHOR),
}
SSH_BLOB = re.compile(r"(?:" + "|".join(re.escape(t) for t in SSH_TYPES) + r") AAAA[0-9A-Za-z+/=]*")
SSH_LINE = re.compile(r"(?:^|\s)(" + "|".join(re.escape(t) for t in SSH_TYPES) + r") AAAA[0-9A-Za-z+/]")

PEM_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 .]+)-----")
PEM_END = re.compile(r"-----END ([A-Z0-9 .]+)-----")
PEM_HEADER = re.compile(r"\s*[A-Za-z][A-Za-z0-9-]*: ")
BASE64_ONLY = re.compile(r"[A-Za-z0-9+/=]+")
PEM_MARK = re.compile(r"-----(BEGIN|END) [A-Z0-9 .]+-----")
BESIDE_MARKS = " \t\"'`#*/;+|>\\nr,"  # quotes, comment signs and escaped line ends
MAX_PEM_LINES = 2000  # a PEM block longer than this (about 120 KB) is not a key or certificate


def pem_blocks(lines: list[str]) -> Iterator[tuple[int, int, str, str]]:
    """Yield (first line, last line, label, base64 body) for each complete PEM block, in one pass.

    Linear in the number of lines, so a file full of unterminated BEGIN lines cannot stall a scan.
    """
    start, label, body, headers = 0, "", list[str](), False
    for number, line in enumerate(lines, 1):
        inline, begin = _inline_blocks(line)
        for name, text in inline:
            yield number, number, name, text
        if inline and not begin:
            start = 0
            continue
        if begin:
            start, label, body, headers = number, begin.group(1).strip(), [], True
            continue
        if not start:
            continue
        end = PEM_END.search(line)
        if end and end.group(1).strip() == label:
            yield start, number, label, "".join(body)
            start = 0
        elif len(body) > MAX_PEM_LINES:
            start = 0
        elif headers and PEM_HEADER.match(line):  # RFC 1421 headers such as Proc-Type, only before the key
            continue
        elif line.strip():
            headers = False
            body.append(line.strip())


def _inline_blocks(line: str) -> tuple[list[tuple[str, str]], re.Match[str] | None]:
    """Whole blocks on one line (a key in a JSON string), as (label, base64 body), and the first BEGIN
    with no END on its line. Each search starts where the last one ended, so it is linear."""
    found: list[tuple[str, str]] = []
    pos = 0
    while True:
        begin = PEM_BEGIN.search(line, pos)
        if begin is None:
            return found, None
        end = f"-----END {begin.group(1)}-----"
        at = line.find(end, begin.end())
        if at < 0:
            return found, begin
        body = line[begin.end():at]
        for mark in ("\\\\n", "\\\\r", "\\n", "\\r"):  # line breaks escaped once or twice
            body = body.replace(mark, "")
        found.append((begin.group(1).strip(), "".join(body.replace("\\/", "/").split())))
        pos = at + len(end)


def _only_key_bytes(text: str) -> bool:
    for mark in ("\\\\n", "\\\\r", "\\n", "\\r"):
        text = text.replace(mark, "")
    return BASE64_ONLY.fullmatch("".join(text.split())) is not None


def _beside_blocks(line: str) -> str:
    """The line without key markers and key bytes. Everything else on it is still checked: only text
    that directly follows a BEGIN marker and is nothing but base64 is taken for a key."""
    keep: list[str] = []
    pos, after_begin = 0, False
    for mark in PEM_MARK.finditer(line):
        part = line[pos:mark.start()]
        if not (after_begin and _only_key_bytes(part)):
            keep.append(part)
        pos, after_begin = mark.end(), mark.group(1) == "BEGIN"
    if not (after_begin and _only_key_bytes(line[pos:])):
        keep.append(line[pos:])
    return " ".join(keep)


def _key_exchange_rules(text: str) -> bool:
    return any(r.quantum_relevance == SHOR and r.category in ("key_establishment", "public_key")
               for r in rules_for_line(text))


def _whole_word_key_exchange(line: str) -> bool:
    """A piece of the line between "/", "+" and "=" that is nothing but a key-exchange name, such as
    X25519 or secp256r1. Letters inside a longer piece are left alone: random key bytes spell "DH" or
    "RSA" somewhere in about one post-quantum key in fifty."""
    line = line.strip()
    return any((len(word) > 2 or word == line) and any(
        r.quantum_relevance == SHOR and r.category in ("key_establishment", "public_key") and r.pattern.fullmatch(word)
        for r in RULES) for word in re.split(r"[/+=\s]+", line) if word)


def _live_text(lines: list[str]) -> bool:
    """Could the lines of a key block be something else? A real key has lines of one length, only the
    last one shorter, and no line that holds a key-exchange name as a word."""
    lines = [x.strip() for x in lines if x.strip()]
    if not lines:
        return False
    width = len(lines[0])
    if any(len(x) != width for x in lines[:-1]) or len(lines[-1]) > width:
        return True
    return any(map(_whole_word_key_exchange, lines)) or (len(lines) > 1 and _key_exchange_rules(lines[-1]))


def _inline_bodies(line: str) -> list[list[str]]:
    """The lines inside each one-line block, split where line breaks were escaped."""
    out, pos, begun = [], 0, False
    for mark in PEM_MARK.finditer(line):
        if begun and mark.group(1) == "END":
            out.append(re.split(r"\\{1,2}[nr]", line[pos:mark.start()]))
        pos, begun = mark.end(), mark.group(1) == "BEGIN"
    return out


def _stray_text(first: str, last: str) -> bool:
    """Does a block's BEGIN line go on after the marker, or its END line hold something before it?"""
    begin, end = PEM_BEGIN.search(first), PEM_END.search(last)
    return bool(begin and first[begin.end():].strip(BESIDE_MARKS)) or bool(end and last[:end.start()].strip(BESIDE_MARKS))


@dataclass(frozen=True)
class KeyFact:
    """One parsed fact: which line, what kind of object, and the algorithm."""
    line: int
    rule_id: str
    title: str
    family: str
    category: str
    relevance: str
    excerpt: str


class DerError(ValueError):
    pass


def _tlv(data: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag, content start, content end) of the DER element at i."""
    if i + 2 > len(data):
        raise DerError("truncated")
    tag, length = data[i], data[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > len(data):
            raise DerError("bad length")
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    if i + length > len(data):
        raise DerError("truncated")
    return tag, i, i + length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        tag, s, e = _tlv(data, i)
        out.append((tag, s, e))
        i = e
        if len(out) > 64:
            raise DerError("too many elements")
    return out


def _oid(data: bytes, s: int, e: int) -> str:
    raw = data[s:e]
    if not raw or len(raw) > 64:  # real ones are under 20 bytes; reading a huge one takes quadratic time
        raise DerError("empty or oversized OID")
    parts, value = [], 0
    for b in raw:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    first = min(parts[0] // 40, 2)
    return ".".join(str(p) for p in [first, parts[0] - 40 * first, *parts[1:]])


def _algid(data: bytes, s: int, e: int) -> tuple[str, str | None]:
    """AlgorithmIdentifier -> (OID, parameter OID if the parameter is an OID)."""
    kids = _children(data, s, e)
    if not kids or kids[0][0] != 0x06:
        raise DerError("not an AlgorithmIdentifier")
    param = _oid(data, kids[1][1], kids[1][2]) if len(kids) > 1 and kids[1][0] == 0x06 else None
    return _oid(data, kids[0][1], kids[0][2]), param


def _key_family(oid: str, param: str | None) -> tuple[str, str, str] | None:
    known = KEY_OIDS.get(oid)
    if known is None:
        return None
    family, category, relevance = known
    if family == "EC" and param:
        family = f"EC ({CURVES.get(param, param)})"
    return family, category, relevance


def _spki(data: bytes, s: int, e: int) -> tuple[str, str | None]:
    kids = _children(data, s, e)
    if not kids or kids[0][0] != 0x30:
        raise DerError("not a SubjectPublicKeyInfo")
    return _algid(data, kids[0][1], kids[0][2])


def parse_der(label: str, data: bytes) -> list[tuple[str, str, tuple[str, str, str] | None]]:
    """Return (kind, OID, family info) facts for one DER object. kind is 'key' or 'signature'."""
    tag, s, e = _tlv(data, 0)
    if tag != 0x30:
        raise DerError("not a SEQUENCE")
    if e != len(data) and not label.startswith("TRUSTED"):  # OpenSSL's trusted form adds data at the end
        raise DerError("something follows the key or certificate")
    top = _children(data, s, e)
    facts: list[tuple[str, str, tuple[str, str, str] | None]] = []
    if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "CERTIFICATE REQUEST",
                 "NEW CERTIFICATE REQUEST"):
        if len(top) < 2:
            raise DerError("not a certificate")
        tbs = _children(data, top[0][1], top[0][2])
        if label.endswith("REQUEST"):
            spki = tbs[2]  # version, subject, subjectPKInfo
        else:
            tbs = tbs[1:] if tbs and tbs[0][0] == 0xA0 else tbs
            spki = tbs[5]  # serial, signature, issuer, validity, subject, subjectPKInfo
        oid, param = _spki(data, spki[1], spki[2])
        facts.append(("key", oid, _key_family(oid, param)))
        sig_oid, _ = _algid(data, top[1][1], top[1][2])
        sig = SIG_OIDS.get(sig_oid)
        facts.append(("signature", sig_oid, (sig[0], "signature", sig[1]) if sig else None))
    elif label == "PUBLIC KEY":
        oid, param = _spki(data, s, e)
        facts.append(("key", oid, _key_family(oid, param)))
    elif label == "PRIVATE KEY":  # PKCS#8: version, AlgorithmIdentifier, key
        if len(top) < 2 or top[1][0] != 0x30:
            raise DerError("not PKCS#8")
        oid, param = _algid(data, top[1][1], top[1][2])
        facts.append(("key", oid, _key_family(oid, param)))
    elif label == "EC PRIVATE KEY":  # version, key, [0] curve OID
        curve = next((_children(data, c[1], c[2]) for c in top if c[0] == 0xA0), [])
        param = _oid(data, curve[0][1], curve[0][2]) if curve and curve[0][0] == 0x06 else None
        facts.append(("key", "1.2.840.10045.2.1", _key_family("1.2.840.10045.2.1", param)))
    return facts


FIXED_LABELS = {
    "RSA PRIVATE KEY": ("RSA", "public_key", SHOR), "RSA PUBLIC KEY": ("RSA", "public_key", SHOR),
    "DSA PRIVATE KEY": ("DSA", "signature", SHOR), "DH PARAMETERS": ("DH", "key_establishment", SHOR),
    "X9.42 DH PARAMETERS": ("DH", "key_establishment", SHOR), "EC PARAMETERS": ("EC", "public_key", SHOR),
}


def _openssh_type(blob: bytes) -> str | None:
    magic = b"openssh-key-v1\0"
    if not blob.startswith(magic):
        return None
    i = len(magic)

    def string() -> bytes:
        nonlocal i
        n = int.from_bytes(blob[i:i + 4], "big")
        i += 4
        value = blob[i:i + n]
        i += n
        if len(value) != n:
            raise DerError("truncated")
        return value

    string(), string(), string()  # cipher, kdf, kdf options
    i += 4  # number of keys
    pub = string()
    n = int.from_bytes(pub[:4], "big")
    return pub[4:4 + n].decode("ascii", "replace")


def _fact(line: int, kind: str, label: str, info: tuple[str, str, str], ssh_type: str | None = None) -> KeyFact:
    """label is the PEM label; ssh_type is set for SSH keys (with label "" for a bare key line)."""
    family, category, relevance = info
    if ssh_type:
        rule, what = "PQC-SSH-001", f"SSH key: {family}"
    elif "CERTIFICATE" in label:
        obj = "Certificate request" if "REQUEST" in label else "Certificate"
        rule, what = ("PQC-CERT-002", f"{obj} signed with {family}") if kind == "signature" else \
            ("PQC-CERT-001", f"{obj} public key: {family}")
    else:
        rule, what = "PQC-PKEY-001", f"Key or parameters: {family}"
    excerpt = f"-----BEGIN {label}----- (contents not shown)" if label else \
        f"{ssh_type} key (key data not shown)"
    return KeyFact(line, rule, what, family, category, relevance, excerpt)


def pem_facts(text: str) -> tuple[list[KeyFact], set[int]]:
    """Facts from PEM blocks and SSH key lines, plus the line numbers they cover.

    Covered lines are kept away from the lexical rules so key bytes never reach an excerpt.
    """
    facts, covered, _ = _pem_scan(text)
    return facts, covered


def unread_keys(text: str) -> list[int]:
    """Lines with a key or certificate marker whose algorithm could not be read (encrypted, damaged,
    unfinished or of a kind pqdocket doesn't know). They are unknown, never clean."""
    return sorted(_pem_scan(text)[2]) if "-----BEGIN " in text or " AAAA" in text else []


def _pem_scan(text: str) -> tuple[list[KeyFact], set[int], set[int]]:
    facts: list[KeyFact] = []
    covered: set[int] = set()
    unread: set[int] = set()
    lines = text.splitlines()
    looked: set[int] = set()  # one-line blocks: each line once, however many are on it
    for first, last, label, body in pem_blocks(lines):
        if first == last:
            if first not in looked and any(map(_live_text, _inline_bodies(lines[first - 1]))):
                unread.add(first)
            looked.add(first)
        elif _live_text([x for x in lines[first:last - 1] if BASE64_ONLY.fullmatch(x.strip())]):
            unread.add(first)
        # Only the marker lines and pure key bytes are kept from the rules. Anything else between two
        # markers is checked like any other line, or code could hide there.
        covered.update(n for n in range(first, last + 1)
                       if n in (first, last) or BASE64_ONLY.fullmatch(lines[n - 1].strip()))
        if first != last and _stray_text(lines[first - 1], lines[last - 1]):
            unread.add(first)
        if label in FIXED_LABELS:
            facts.append(_fact(first, "key", label, FIXED_LABELS[label]))
            if not _is_der(body):
                unread.add(first)
            continue
        try:
            der = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            unread.add(first)
            continue
        if label == "OPENSSH PRIVATE KEY":
            try:
                key_type = _openssh_type(der)
            except (DerError, IndexError):
                key_type = None
            if key_type is not None and key_type in SSH_TYPES:
                facts.append(_fact(first, "key", label, SSH_TYPES[key_type], key_type))
            else:
                unread.add(first)
            continue
        found, complete = _der_read(first, label, der)
        facts.extend(found)
        if not complete:
            unread.add(first)
    # Lines starting a PEM block that never ends (truncated file) are still kept away from rules.
    in_block = False
    for number, line in enumerate(lines, 1):
        if number in covered:
            in_block = False
            continue
        stripped = line.strip()
        if PEM_BEGIN.search(line) or (in_block and BASE64_ONLY.fullmatch(stripped)):
            if PEM_BEGIN.search(line):
                in_block = True
                unread.add(number)
            covered.add(number)
            continue
        in_block = False
        if any(_whole_word_key_exchange(blob.group().split(" ", 1)[1]) for blob in SSH_BLOB.finditer(line)):
            unread.add(number)
        for ssh in SSH_LINE.finditer(line):
            facts.append(_fact(number, "key", "", SSH_TYPES[ssh.group(1)], ssh.group(1)))
    return facts, covered, unread


def _is_der(body: str) -> bool:
    """One whole DER sequence. Encrypted old-style keys aren't, so they count as not read."""
    try:
        data = base64.b64decode(body, validate=True)
        tag, _, end = _tlv(data, 0)
    except (binascii.Error, ValueError):
        return False
    return tag == 0x30 and end == len(data)


def der_unread(raw: bytes) -> bool:
    """A binary key or certificate with some part that wasn't recognised."""
    return raw.startswith(b"\x30") and not any(
        _der_read(1, label, raw)[1] for label in ("CERTIFICATE", "PUBLIC KEY", "PRIVATE KEY"))


def _der_read(line: int, label: str, der: bytes) -> tuple[list[KeyFact], bool]:
    """Facts, and whether every algorithm in the object was recognised."""
    try:
        parsed = parse_der(label, der)
    except (DerError, IndexError):
        return [], False
    facts = [_fact(line, kind, label, info) for kind, _, info in parsed if info is not None]
    return facts, bool(parsed) and len(facts) == len(parsed)


def _der_facts(line: int, label: str, der: bytes) -> list[KeyFact]:
    return _der_read(line, label, der)[0]


def der_file_facts(raw: bytes) -> list[KeyFact]:
    """A binary .crt/.cer/.der/.key file: try certificate, public key, private key in turn."""
    if not raw.startswith(b"\x30"):
        return []
    for label in ("CERTIFICATE", "PUBLIC KEY", "PRIVATE KEY"):
        facts = _der_facts(1, label, raw)
        if facts:
            return facts
    return []


def iter_lines_outside(text: str, covered: set[int]) -> Iterator[tuple[int, str]]:
    """Every line for the rules, without key bytes: code beside a key is still checked."""
    for number, line in enumerate(text.splitlines(), 1):
        if number in covered:
            if "-----BEGIN " not in line and "-----END " not in line:
                continue
            line = _beside_blocks(line)
        line = SSH_BLOB.sub(" ", line)
        if line.strip():
            yield number, line
