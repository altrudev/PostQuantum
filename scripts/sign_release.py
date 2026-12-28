# SPDX-License-Identifier: Apache-2.0
"""Sign a pqdocket release with the maintainer's release key (Ed25519 + ML-DSA-65) and stamp it.

Writes release-signature.json next to the files: a pqdocket record whose bundle names the commit,
the tag and each file's size and SHA-256. Called by scripts/release.sh; complete the Bitcoin stamp
a few hours later with `pqdocket stamp release-signature.json` and upload it again.

Usage:
  python scripts/sign_release.py --preflight --commit <sha>
  python scripts/sign_release.py --dir release-out --keys <release key folder> --commit <sha>
                                 --expect-key-id <RELEASE-KEY-ID> [--no-stamp]

Before the key is touched it refuses unless:
  - the repository is still at --commit (the commit the files were built from) with no changes and
    no untracked files, so the signed commit is the one the files came from;
  - no AI agent or remote shell is running on this machine (they run as you and could read the
    unlocked key or the passphrase); --preflight runs only these checks, before the stick goes in;
  - both private key files are passphrase-protected.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pqdocket import __version__
from pqdocket.cli import ask_passphrase, write_release_signature
from pqdocket.record import (
    RecordError,
    add_stamps,
    format_key_id,
    keys_fully_encrypted,
    load_public,
    make_release_bundle,
    normalize_key_id,
    sign,
)
from pqdocket.release import SIGNATURE_FILE

COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# Programs that let an AI agent or a remote session act as you on this machine. Matched against
# the program name (exact) or the whole command line (substring). PQDOCKET_AGENT_PATTERNS adds
# more substrings, separated by ':'; it can't remove these.
AGENT_PROGRAMS = ("altru-remote-agent", "claude", "codex", "aider", "goose")
AGENT_COMMANDS = ("lullwire tool serve", "lullwire mcp-shell", "mcp_bridge", "desktop-commander")


def running_agents(proc: Path = Path("/proc")) -> list[str]:
    """Agent or remote-shell processes on this machine, as 'pid name'. Fails closed without /proc."""
    if not proc.is_dir():
        raise RecordError("can't list processes here (no /proc), so agent sessions can't be ruled out")
    extra = tuple(p for p in os.environ.get("PQDOCKET_AGENT_PATTERNS", "").split(":") if p)
    found = []
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            argv = [a.decode("utf-8", "replace") for a in (entry / "cmdline").read_bytes().split(b"\0") if a]
        except OSError:
            continue
        if not argv:
            continue
        program = Path(argv[0]).name
        line = " ".join([program, *argv[1:]])
        # argv[1:3] too: many agents are scripts, so the program is node or python and the name comes next
        if any(Path(a).name in AGENT_PROGRAMS for a in argv[:3]) or any(c in line for c in (*AGENT_COMMANDS, *extra)):
            found.append(f"{entry.name} {line[:80]}")
    return sorted(found)


def repo_problems(repo: Path, commit: str) -> list[str]:
    """Why the repository is not exactly `commit` (empty if it is)."""
    if not COMMIT.fullmatch(commit):
        return [f"--commit {commit!r} is not a full commit hash"]
    def git(*args: str) -> str:
        return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True).stdout
    problems = []
    head = git("rev-parse", "HEAD").strip()
    if head != commit:
        problems.append(f"HEAD moved since the build: now {head}, built from {commit}")
    dirty = git("status", "--porcelain", "--untracked-files=all").splitlines()
    if dirty:
        problems.append("the repository has changes or untracked files: " + ", ".join(d[3:] for d in dirty[:5]))
    return problems


def main(argv: list[str] | None = None, ask: Callable[[Path], str | None] = ask_passphrase,
         agents: Callable[[], list[str]] = running_agents, repo: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--preflight", action="store_true", help="only check the repository and agent sessions")
    parser.add_argument("--commit", required=True, help="the commit the files were built from")
    parser.add_argument("--dir", type=Path)
    parser.add_argument("--keys", type=Path)
    parser.add_argument("--no-stamp", action="store_true")
    parser.add_argument("--expect-key-id", help="RELEASE-KEY-ID: refuse any other key")
    args = parser.parse_args(argv)

    def refuse(why: str) -> int:
        print(f"sign_release: {why}; nothing signed", file=sys.stderr)
        return 1

    try:
        problems = repo_problems(repo, args.commit)
        if problems:
            return refuse("; ".join(problems))
        found = agents()
    except (RecordError, OSError, subprocess.CalledProcessError) as exc:
        return refuse(str(exc))
    if found:
        return refuse("agent or remote-shell sessions are running as programs on this machine; stop them "
                      "(and run this from a terminal you type in yourself):\n  " + "\n  ".join(found))
    if args.preflight:
        print("Preflight: repository is exactly the built commit; no agent sessions running.")
        return 0
    if args.dir is None or args.keys is None or not args.expect_key_id:
        parser.error("--dir, --keys and --expect-key-id are required unless --preflight")

    sums = args.dir / "SHA256SUMS"
    try:
        listed = [line.split(maxsplit=1)[1].strip().removeprefix("./") for line in sums.read_text().splitlines()
                  if line.strip()]
    except (OSError, IndexError):
        return refuse("SHA256SUMS is missing or malformed in --dir")
    names = [*listed, "SHA256SUMS"]
    # Exactly the files SHA256SUMS names, and nothing else may be in the folder.
    present = sorted(p.name for p in args.dir.iterdir())
    if sorted(names) != present or len(set(names)) != len(names):
        return refuse(f"--dir must hold exactly the files in SHA256SUMS plus SHA256SUMS (found {present})")
    files = [args.dir / n for n in names]
    if any(not f.is_file() or f.is_symlink() for f in files) or \
            not any(n.endswith(".whl") for n in names) or not any(n.endswith(".tar.gz") for n in names) \
            or "release-evidence.json" not in names:
        return refuse("the wheel, sdist, release-evidence.json and SHA256SUMS must be in --dir")
    done = subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=args.dir, check=False)
    if done.returncode != 0:
        return refuse("files differ from SHA256SUMS")
    keys = args.keys.expanduser()
    try:
        if load_public(keys)["key_id"] != normalize_key_id(args.expect_key_id):
            return refuse(f"the key in {keys} is not the one in RELEASE-KEY-ID")
        if not keys_fully_encrypted(keys):
            return refuse(f"the release key in {keys} must be passphrase-protected (both key files); "
                          "make it with pqdocket keygen --passphrase")
        record = sign(make_release_bundle("pqdocket", __version__, args.commit, files), keys, ask(keys))
        if not args.no_stamp:
            for line in add_stamps(record):
                print(f"  {line}")
        write_release_signature(record, args.dir / SIGNATURE_FILE)
    except RecordError as exc:
        return refuse(str(exc))
    print(f"Signed {len(files)} files as {SIGNATURE_FILE} with release key {format_key_id(record['signer']['key_id'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
