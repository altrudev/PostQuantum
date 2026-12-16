# SPDX-License-Identifier: Apache-2.0
"""Signed pqdocket releases.

A release signature (`release-signature.json`) is a record in the same format as signed verdicts,
but its bundle names a release: commit, tag, and each file's size and SHA-256. It is signed with
the maintainer's release key (Ed25519 + ML-DSA-65) and carries FreeTSA and Bitcoin time stamps.
Releases are a different kind of bundle from verdicts, so one can never pass for the other.

The pqdocket authors sign their own releases only; they never sign anyone's verdicts.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import ots
from .record import RecordError, Verification, load_record, verify

SIGNATURE_FILE = "release-signature.json"


@dataclass
class ReleaseCheck:
    record: Verification
    files: list[tuple[str, str]] = field(default_factory=list)  # (name, "ok" | "missing" | "changed")

    @property
    def ok(self) -> bool:
        states = [s for _, s in self.files]
        return self.record.ok and "changed" not in states and "ok" in states


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_release(folder: Path, expected_key_id: str | None, online: bool = False,
                   header_for: Callable[[int], ots.Header] | None = None,
                   signature: Path | None = None) -> ReleaseCheck:
    """Check the signature, then every listed file found in `folder`. At least one listed file
    must be present and every present one must match; missing ones are only reported, so a
    downloaded wheel alone can be checked."""
    sig = signature or folder / SIGNATURE_FILE
    if sig.suffix.lower() != ".json":
        raise RecordError("a release signature is a .json file")
    result = verify(load_record(sig).record, expected_key_id, online=online, header_for=header_for, kind="release")
    check = ReleaseCheck(result)
    if not result.ok:
        return check
    release: dict[str, Any] = result.bundle["release"]
    for art in release["artifacts"]:
        path = folder / art["name"]
        if not path.is_file() or path.is_symlink():
            check.files.append((art["name"], "missing"))
        elif path.stat().st_size != art["bytes"] or _sha256(path) != art["sha256"]:
            check.files.append((art["name"], "changed"))
        else:
            check.files.append((art["name"], "ok"))
    return check
