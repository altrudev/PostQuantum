# SPDX-License-Identifier: Apache-2.0
"""Signed pqdocket releases.

A release signature (`release-signature.json`) is a record in the same format as signed verdicts,
but its bundle names a release: commit, tag, and each file's size and SHA-256. It is signed with
the maintainer's release key (Ed25519 + ML-DSA-65) and carries FreeTSA and Bitcoin time stamps.
Releases are a different kind of bundle from verdicts, so one can never pass for the other.

Checking a folder of downloads is strict: every file in it must be one the signature lists (or
the signature itself), every listed file present must match, and at least one package (wheel or
sdist) must be there. A release signature must carry a FreeTSA stamp, so a stolen key can't make
an undated signature look like an old one.

The pqdocket authors sign their own releases only; they never sign anyone's verdicts.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import ots
from .record import RecordError, Verification, load_record, verify

SIGNATURE_FILE = "release-signature.json"
PACKAGE_SUFFIXES = (".whl", ".tar.gz")


@dataclass
class ReleaseCheck:
    record: Verification
    # (name, "ok" | "missing" | "changed" | "symlink" | "not covered")
    files: list[tuple[str, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.record.ok and not self.problems


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_release(folder: Path, expected_key_id: str | None, online: bool = False,
                   header_for: Callable[[int], ots.Header] | None = None,
                   signature: Path | None = None, version: str | None = None,
                   signed_before: datetime | None = None, require_stamp: bool = True) -> ReleaseCheck:
    sig = signature or folder / SIGNATURE_FILE
    if sig.suffix.lower() != ".json":
        raise RecordError("a release signature is a .json file")
    result = verify(load_record(sig).record, expected_key_id, online=online, header_for=header_for, kind="release")
    check = ReleaseCheck(result)
    if not result.ok:
        return check
    release: dict[str, Any] = result.bundle["release"]
    if version is not None and version.lstrip("v") != release["version"]:
        check.problems.append(f"this signature is for {release['tag']}, not v{version.lstrip('v')}")
    freetsa = [t for n, t in result.existed_by if n == "FreeTSA"]
    if require_stamp and not freetsa:
        check.problems.append("a release signature must carry a FreeTSA time stamp; this one has none")
    if signed_before is not None and (not freetsa or freetsa[0] >= signed_before):
        check.problems.append(f"not shown to exist before {signed_before:%Y-%m-%d %H:%M} UTC (the key's retirement)")
    listed = {a["name"]: a for a in release["artifacts"]}
    for name, art in listed.items():
        path = folder / name
        if path.is_symlink():
            check.files.append((name, "symlink"))
        elif path.exists() and not path.is_file():
            check.files.append((name, "symlink"))  # a folder or device under a signed name: not the file
        elif not path.exists():
            check.files.append((name, "missing"))
        elif path.stat().st_size != art["bytes"] or _sha256(path) != art["sha256"]:
            check.files.append((name, "changed"))
        else:
            check.files.append((name, "ok"))
    allowed = set(listed) | ({sig.name} if sig.parent.resolve() == folder.resolve() else set())
    for entry in sorted(folder.iterdir(), key=lambda p: p.name):
        if entry.name not in allowed:
            check.files.append((entry.name, "not covered"))
    states = dict(check.files)
    if any(s in ("changed", "symlink", "not covered") for s in states.values()):
        check.problems.append("the folder holds files that are not exactly what was signed")
    if not any(states.get(n) == "ok" for n in listed if n.endswith(PACKAGE_SUFFIXES)):
        check.problems.append("no signed package (wheel or sdist) is in this folder")
    return check
