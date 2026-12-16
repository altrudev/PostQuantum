# SPDX-License-Identifier: Apache-2.0
"""RFC 3161 time stamps from FreeTSA, made and checked with the `openssl ts` program.

Only a SHA-256 hash is sent. Tokens are checked against FreeTSA's pinned root (and nothing else)
at the token's own time, so a token stays good after the authority's certificate expires.
FreeTSA signs with classical cryptography: a quantum computer could one day forge its tokens, so
OpenTimestamps (hash-only, Bitcoin) is stamped alongside.
"""
from __future__ import annotations

import calendar
import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path

from .net import http

FREETSA_URL = "https://freetsa.org/tsr"
FREETSA_ROOT_SHA256 = "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"
MAX_TOKEN = 64 * 1024
TIME_LINE = re.compile(r"^Time stamp: (\w{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? (\d{4}) GMT$", re.MULTILINE)
MONTHS = {m: i for i, m in enumerate(calendar.month_abbr) if m}


class TSAError(ValueError):
    pass


@dataclass(frozen=True)
class Stamped:
    time: datetime
    token: bytes


def root_pem() -> str:
    pem = (resources.files("pqdocket") / "data" / "freetsa-root.pem").read_text("ascii")
    import base64
    der = base64.b64decode("".join(pem.strip().splitlines()[1:-1]))
    if hashlib.sha256(der).hexdigest() != FREETSA_ROOT_SHA256:
        raise TSAError("the bundled FreeTSA root is not the pinned one")
    return pem


def _env(tmp: Path) -> dict[str, str]:
    """openssl may use only the pinned root: point its default trust store at nothing."""
    return {**os.environ, "SSL_CERT_DIR": str(tmp), "SSL_CERT_FILE": str(tmp / "none")}


def _run(exe: str, args: list[str], tmp: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run([exe, *args], capture_output=True, text=True, timeout=60, check=False, env=_env(tmp))
    except (OSError, subprocess.SubprocessError) as exc:
        raise TSAError(f"openssl ts failed: {exc}") from exc


def token_time(exe: str, token: bytes) -> datetime:
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        (tmp / "token.der").write_bytes(token)
        done = _run(exe, ["ts", "-reply", "-token_in", "-in", str(tmp / "token.der"), "-text"], tmp)
    m = TIME_LINE.search(done.stdout) if done.returncode == 0 else None
    if not m:
        raise TSAError("the token's time can't be read")
    mon, day, hh, mm, ss, year = m.groups()
    if mon not in MONTHS:
        raise TSAError("the token's time can't be read")
    return datetime(int(year), MONTHS[mon], int(day), int(hh), int(mm), int(ss), tzinfo=UTC)


def verify(exe: str, token: bytes, digest: bytes) -> datetime:
    """The time FreeTSA vouches `digest` existed at. Raises TSAError if the token isn't good."""
    if len(token) > MAX_TOKEN or len(digest) != 32:
        raise TSAError("token too large or wrong hash size")
    when = token_time(exe, token)
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        (tmp / "token.der").write_bytes(token)
        (tmp / "root.pem").write_text(root_pem(), encoding="ascii")
        done = _run(exe, ["ts", "-verify", "-digest", digest.hex(), "-token_in", "-in", str(tmp / "token.der"),
                          "-CAfile", str(tmp / "root.pem"), "-attime", str(int(when.timestamp()))], tmp)
    if done.returncode != 0 or "Verification: OK" not in done.stdout:
        raise TSAError("the FreeTSA token does not verify for this record")
    return when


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
