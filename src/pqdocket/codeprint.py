# SPDX-License-Identifier: Apache-2.0
"""Which code a verdict is about: one fingerprint over every file in the folder.

Fingerprint: SHA-256 of b"pqdocket-code-v1\\n", then one row per entry, sorted by path bytes: the path
(with "/"), a zero byte, a value and b"\\n". The value is the lowercase hex SHA-256 of a file's content;
"link " and the hex SHA-256 of its target for a symlink; "size " and the size for a file past the limits
below; "special" for anything else. Files left out of the check with --exclude are included.
"""
from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

DOMAIN = b"pqdocket-code-v1\n"
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
REF = re.compile(r"refs/[A-Za-z0-9._/@+-]{1,200}")


MAX_FILE = 1 << 30   # larger files, and files past MAX_TOTAL, are compared by size only, and named
MAX_TOTAL = 4 << 30


@dataclass(frozen=True)
class Print:
    fingerprint: str
    too_large: list[str]
    unreadable: list[str]


def fingerprint(base: Path, files: Iterable[Path], links: Iterable[Path] = ()) -> Print:
    rows, too_large, unreadable, budget = [], list[str](), list[str](), MAX_TOTAL
    for path in sorted(files, key=lambda p: os.fsencode(p.relative_to(base).as_posix())):
        name = path.relative_to(base).as_posix()
        try:
            size = path.stat().st_size
            if size > MAX_FILE or size > budget:
                too_large.append(name)
                value = f"size {size}"
            else:
                budget -= size
                h = hashlib.sha256()
                with path.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                value = h.hexdigest()
        except OSError:
            unreadable.append(name)
            value = "unreadable"
        rows.append((os.fsencode(name), value))
    for path in links:
        try:
            value = "link " + hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
        except OSError:
            value = "special"
        rows.append((os.fsencode(path.relative_to(base).as_posix()), value))
    total = hashlib.sha256(DOMAIN)
    for raw, value in sorted(rows):
        total.update(raw + b"\0" + value.encode() + b"\n")
    return Print(total.hexdigest(), too_large, unreadable)


def snapshot(files: Iterable[Path]) -> dict[Path, tuple[int, ...] | None]:
    """Size, times and inode of each file: cheap to take again, to notice a change during a check."""
    out: dict[Path, tuple[int, ...] | None] = {}
    for path in files:
        try:
            st = path.stat()
            out[path] = (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
        except OSError:
            out[path] = None
    return out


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
