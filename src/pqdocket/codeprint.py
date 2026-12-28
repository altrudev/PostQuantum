# SPDX-License-Identifier: Apache-2.0
"""Which code a verdict is about: one fingerprint over the path and content of every file in scope.

Fingerprint: SHA-256 of b"pqdocket-code-v1\\n", then for each file, sorted by path bytes,
its path (with "/"), a zero byte, the lowercase hex SHA-256 of its content, and b"\\n".
"""
from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterable
from pathlib import Path

DOMAIN = b"pqdocket-code-v1\n"
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
REF = re.compile(r"refs/[A-Za-z0-9._/@+-]{1,200}")


def _content(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return "unreadable"  # never equal to a real hash, so it can't match a readable copy
    return h.hexdigest()


def fingerprint(base: Path, files: Iterable[Path]) -> str:
    rows = sorted((os.fsencode(p.relative_to(base).as_posix()), _content(p)) for p in files)
    h = hashlib.sha256(DOMAIN)
    for name, digest in rows:
        h.update(name + b"\0" + digest.encode() + b"\n")
    return h.hexdigest()


def git_head(root: Path) -> str | None:
    """The commit the folder's own .git names. Read as plain text: git is never run, because a
    repository's settings can make git run programs. It is what the folder says, not a check."""
    git = root / ".git"

    def text(path: Path, cap: int) -> str:
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > cap:
                return ""
            return path.read_text("ascii", errors="replace")
        except OSError:
            return ""

    if git.is_symlink() or not git.is_dir():
        return None
    head = text(git / "HEAD", 1000).strip()
    if COMMIT.fullmatch(head):
        return head
    ref = head.removeprefix("ref: ").strip()
    if not head.startswith("ref: ") or not REF.fullmatch(ref) or ".." in ref:
        return None
    commit = text(git / ref, 1000).strip()
    if not commit:
        for line in text(git / "packed-refs", 5_000_000).splitlines():
            if line.endswith(" " + ref):
                commit = line.split(" ", 1)[0]
    return commit if COMMIT.fullmatch(commit) else None
