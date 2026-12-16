# SPDX-License-Identifier: Apache-2.0
"""RFC 3161 time stamps from FreeTSA, made and checked with the `openssl ts` program.

Only a SHA-256 hash is sent. Tokens are checked against FreeTSA's pinned root (and nothing else)
at the token's own time, so a token stays good after the authority's certificate expires.

openssl alone is more lenient than the checker in the record page, so before openssl sees a token
pqdocket requires the same strict form the page does: DER with shortest lengths and no trailing
bytes, no CRLs, exactly one signer and no unsigned attributes, SHA-256 imprint. The time is read
from the signed TSTInfo itself (with its fraction and accuracy), never from openssl's text output.

FreeTSA signs with classical cryptography: a quantum computer could one day forge its tokens, so
OpenTimestamps (hash-only, Bitcoin) is stamped alongside.
"""
from __future__ import annotations

import base64
import hashlib
import math
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path

from .net import http

FREETSA_URL = "https://freetsa.org/tsr"
FREETSA_ROOT_SHA256 = "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"
MAX_TOKEN = 64 * 1024
# No pqdocket record can be older than this; an older time would mean a retired or leaked key.
MIN_TIME = datetime(2025, 1, 1, tzinfo=UTC)
# The only certificates a token may carry: FreeTSA's time-stamping certificate (valid 2026-2040)
# and its root, by SHA-256 of their DER. Pinned in the page too, so both refuse the same tokens.
ALLOWED_CERTS = {
    "32e841a95cc1164101ffde41298ef2fc75c1c4372ef095e88a6bbd47dfb191fc",  # FreeTSA TSA, P-384
    FREETSA_ROOT_SHA256,
}
MAX_ACCURACY = 3600.0  # seconds; a real authority states well under a second
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
GEN_TIME = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$")


class TSAError(ValueError):
    pass


@dataclass(frozen=True)
class Times:
    gen: datetime    # genTime, whole seconds (fraction dropped)
    bound: datetime  # genTime + fraction + accuracy, rounded up: what "existed by" reports


@dataclass(frozen=True)
class Stamped:
    time: datetime  # the bound: genTime plus accuracy, rounded up to the second
    token: bytes


# ---------------------------------------------------------------- strict DER

def _tlv(data: bytes, i: int, end: int) -> tuple[int, int, int]:
    """(tag, content start, content end); DER only: definite, shortest lengths, low tags."""
    if i + 2 > end:
        raise TSAError("malformed token")
    tag, first = data[i], data[i + 1]
    if tag & 0x1F == 0x1F:
        raise TSAError("malformed token (high tag)")
    i += 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or n > 3 or i + n > end or data[i] == 0:
            raise TSAError("malformed token (not DER)")
        length = int.from_bytes(data[i:i + n], "big")
        if length < 0x80 or (n > 1 and length < (1 << (8 * (n - 1)))):
            raise TSAError("malformed token (not DER)")
        i += n
    if i + length > end:
        raise TSAError("malformed token")
    return tag, i, i + length


def _kids(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        t = _tlv(data, i, end)
        out.append(t)
        i = t[2]
        if len(out) > 256:
            raise TSAError("malformed token")
    return out


def _walk(data: bytes, start: int, end: int, depth: int = 0) -> None:
    """Every constructed element must be exactly a sequence of DER elements."""
    if depth > 32:
        raise TSAError("malformed token")
    for tag, s, e in _kids(data, start, end):
        if tag & 0x20:
            _walk(data, s, e, depth + 1)


def _oid(data: bytes, s: int, e: int) -> str:
    parts, value = [], 0
    for b in data[s:e]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    if not parts:
        raise TSAError("malformed token")
    first = min(parts[0] // 40, 2)
    return ".".join(str(p) for p in [first, parts[0] - 40 * first, *parts[1:]])


def _int(data: bytes, s: int, e: int) -> int:
    return int.from_bytes(data[s:e], "big", signed=True)


def _elem_start(t: tuple[int, int, int]) -> int:
    length = t[2] - t[1]
    return t[1] - (2 if length < 0x80 else 2 + (length.bit_length() + 7) // 8)


def inspect(token: bytes) -> Times:
    """Check the token's form and return its time and the latest time it vouches for."""
    try:
        return _inspect(token)
    except (OverflowError, ValueError) as exc:
        if isinstance(exc, TSAError):
            raise
        raise TSAError("the token's time or accuracy is not valid") from exc


def _inspect(token: bytes) -> Times:
    if len(token) > MAX_TOKEN:
        raise TSAError("token too large")
    tag, s, e = _tlv(token, 0, len(token))
    if tag != 0x30 or e != len(token):
        raise TSAError("malformed token (trailing bytes)")
    _walk(token, s, e)
    ci = _kids(token, s, e)
    if len(ci) != 2 or ci[0][0] != 0x06 or _oid(token, ci[0][1], ci[0][2]) != OID_SIGNED_DATA or ci[1][0] != 0xA0:
        raise TSAError("the token isn't signed data")
    sd_wrap = _kids(token, ci[1][1], ci[1][2])
    if len(sd_wrap) != 1 or sd_wrap[0][0] != 0x30:
        raise TSAError("unreadable signed data")
    sd = _kids(token, sd_wrap[0][1], sd_wrap[0][2])
    tags = [t for t, _, _ in sd]
    if tags[:3] != [0x02, 0x31, 0x30] or tags[-1] != 0x31 or any(t == 0xA1 for t in tags) or \
            tags[3:-1] not in ([], [0xA0]):
        raise TSAError("unexpected parts in the token (CRLs or unknown fields)")
    seen: set[str] = set()
    for part in sd[3:-1]:  # [0] certificates: only the pinned FreeTSA ones, each at most once
        for cert in _kids(token, part[1], part[2]):
            digest = hashlib.sha256(token[_elem_start(cert):cert[2]]).hexdigest()
            if digest not in ALLOWED_CERTS:
                raise TSAError("the token carries a certificate that is not FreeTSA's")
            if digest in seen:
                raise TSAError("a certificate appears twice in the token")
            seen.add(digest)
    signers = _kids(token, sd[-1][1], sd[-1][2])
    if len(signers) != 1:
        raise TSAError("the token must have exactly one signer")
    if any(t == 0xA1 for t, _, _ in _kids(token, signers[0][1], signers[0][2])):
        raise TSAError("unexpected unsigned attributes in the token")
    eci = _kids(token, sd[2][1], sd[2][2])
    if len(eci) != 2 or _oid(token, eci[0][1], eci[0][2]) != OID_TST_INFO or eci[1][0] != 0xA0:
        raise TSAError("the token isn't a time stamp")
    octet = _kids(token, eci[1][1], eci[1][2])
    if len(octet) != 1 or octet[0][0] != 0x04:
        raise TSAError("the token isn't a time stamp")
    info = token[octet[0][1]:octet[0][2]]
    t, s2, e2 = _tlv(info, 0, len(info))
    if t != 0x30 or e2 != len(info):
        raise TSAError("malformed time-stamp info")
    _walk(info, s2, e2)
    f = _kids(info, s2, e2)
    if len(f) < 5 or [x[0] for x in f[:5]] != [0x02, 0x06, 0x30, 0x02, 0x18]:
        raise TSAError("malformed time-stamp info")
    imprint = _kids(info, f[2][1], f[2][2])
    alg = _kids(info, imprint[0][1], imprint[0][2]) if imprint and imprint[0][0] == 0x30 else []
    if not alg or alg[0][0] != 0x06 or _oid(info, alg[0][1], alg[0][2]) != OID_SHA256:
        raise TSAError("the token's hash is not SHA-256")
    m = GEN_TIME.match(info[f[4][1]:f[4][2]].decode("ascii", "replace"))
    if not m:
        raise TSAError("the token's time is not valid")
    y, mo, d, hh, mi, ss, frac = m.groups()
    try:
        when = datetime(int(y), int(mo), int(d), int(hh), int(mi), int(ss), tzinfo=UTC)
    except ValueError as exc:
        raise TSAError("the token's time is not valid") from exc
    slack = float(f"0.{frac}") if frac else 0.0
    if len(f) > 5 and f[5][0] == 0x30:  # accuracy: seconds, [0] millis, [1] micros
        for at, a_s, a_e in _kids(info, f[5][1], f[5][2]):
            if a_e - a_s > 4 or a_e == a_s or info[a_s] & 0x80:
                raise TSAError("the token's accuracy is not valid")
            slack += {0x02: 1.0, 0x80: 0.001, 0x81: 0.000001}.get(at, 0.0) * _int(info, a_s, a_e)
    if slack > MAX_ACCURACY:
        raise TSAError("the token's accuracy is too loose to date anything")
    return Times(when, when + timedelta(seconds=math.ceil(slack)))


# ---------------------------------------------------------------- openssl

def root_pem() -> str:
    pem = (resources.files("pqdocket") / "data" / "freetsa-root.pem").read_text("ascii")
    der = base64.b64decode("".join(pem.strip().splitlines()[1:-1]))
    if hashlib.sha256(der).hexdigest() != FREETSA_ROOT_SHA256:
        raise TSAError("the bundled FreeTSA root is not the pinned one")
    return pem


def clean_env(tmp: Path) -> dict[str, str]:
    """No user openssl config, modules or engines, and a default trust store of nothing."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "SSL_CERT_DIR", "SSL_CERT_FILE")}
    return {**env, "OPENSSL_CONF": os.devnull, "SSL_CERT_DIR": str(tmp), "SSL_CERT_FILE": str(tmp / "none")}


def _run(exe: str, args: list[str], tmp: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run([exe, *args], capture_output=True, text=True, timeout=60, check=False,
                              env=clean_env(tmp))
    except (OSError, subprocess.SubprocessError) as exc:
        raise TSAError(f"openssl ts failed: {exc}") from exc


def verify(exe: str, token: bytes, digest: bytes) -> datetime:
    """The latest time FreeTSA vouches `digest` existed by. Raises TSAError if the token isn't good."""
    if len(digest) != 32:
        raise TSAError("wrong hash size")
    times = inspect(token)
    if times.gen < MIN_TIME:
        raise TSAError(f"the token's time ({times.gen:%Y-%m-%d}) is before 2025, which no pqdocket record can be")
    gen = times.gen.timestamp()  # the chain is checked at genTime, as the page does
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        (tmp / "token.der").write_bytes(token)
        (tmp / "root.pem").write_text(root_pem(), encoding="ascii")
        done = _run(exe, ["ts", "-verify", "-digest", digest.hex(), "-token_in", "-in", str(tmp / "token.der"),
                          "-CAfile", str(tmp / "root.pem"), "-attime", str(int(gen))], tmp)
    if done.returncode != 0 or "Verification: OK" not in done.stdout:
        raise TSAError("the FreeTSA token does not verify for this record")
    return times.bound


def stamp(exe: str, digest: bytes) -> Stamped:
    """Ask FreeTSA to stamp `digest`; check the answer (including its nonce) before keeping it."""
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        req, resp, tok = tmp / "req.tsq", tmp / "resp.tsr", tmp / "token.der"
        done = _run(exe, ["ts", "-query", "-digest", digest.hex(), "-sha256", "-cert", "-out", str(req)], tmp)
        if done.returncode != 0:
            raise TSAError("openssl could not build the time-stamp request")
        status, body = http("POST", FREETSA_URL, data=req.read_bytes(),
                            headers={"Content-Type": "application/timestamp-query"}, cap=MAX_TOKEN)
        if status != 200:
            raise TSAError(f"FreeTSA answered {status}")
        resp.write_bytes(body)
        (tmp / "root.pem").write_text(root_pem(), encoding="ascii")
        done = _run(exe, ["ts", "-verify", "-queryfile", str(req), "-in", str(resp), "-CAfile", str(tmp / "root.pem")],
                    tmp)
        if done.returncode != 0 or "Verification: OK" not in done.stdout:
            raise TSAError("FreeTSA's answer did not verify")
        done = _run(exe, ["ts", "-reply", "-in", str(resp), "-token_out", "-out", str(tok)], tmp)
        if done.returncode != 0:
            raise TSAError("could not take the token out of FreeTSA's answer")
        token = tok.read_bytes()
    return Stamped(verify(exe, token, digest), token)
