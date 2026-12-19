# SPDX-License-Identifier: Apache-2.0
"""Sign a pqdocket release with the maintainer's release key (Ed25519 + ML-DSA-65) and stamp it.

Writes release-signature.json next to the files: a pqdocket record whose bundle names the commit,
the tag and each file's size and SHA-256. Called by scripts/release.sh; complete the Bitcoin stamp
a few hours later with `pqdocket stamp release-signature.json` and upload it again.

Usage: python scripts/sign_release.py --dir release-out --keys <release key folder> [--no-stamp]
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pqdocket import __version__
from pqdocket.cli import ask_passphrase, write_release_signature
from pqdocket.record import (
    RecordError,
    add_stamps,
    format_key_id,
    load_public,
    make_release_bundle,
    normalize_key_id,
    sign,
)
from pqdocket.release import SIGNATURE_FILE


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--no-stamp", action="store_true")
    parser.add_argument("--expect-key-id", required=True, help="RELEASE-KEY-ID: refuse any other key")
    args = parser.parse_args(argv)
    sums = args.dir / "SHA256SUMS"
    try:
        listed = [line.split(maxsplit=1)[1].strip().removeprefix("./") for line in sums.read_text().splitlines()
                  if line.strip()]
    except (OSError, IndexError):
        print("sign_release: SHA256SUMS is missing or malformed in --dir", file=sys.stderr)
        return 1
    names = [*listed, "SHA256SUMS"]
    # Exactly the files SHA256SUMS names, and nothing else may be in the folder.
    present = sorted(p.name for p in args.dir.iterdir())
    if sorted(names) != present or len(set(names)) != len(names):
        print(f"sign_release: --dir must hold exactly the files in SHA256SUMS plus SHA256SUMS (found {present})",
              file=sys.stderr)
        return 1
    files = [args.dir / n for n in names]
    if any(not f.is_file() or f.is_symlink() for f in files) or \
            not any(n.endswith(".whl") for n in names) or not any(n.endswith(".tar.gz") for n in names) \
            or "release-evidence.json" not in names:
        print("sign_release: the wheel, sdist, release-evidence.json and SHA256SUMS must be in --dir", file=sys.stderr)
        return 1
    done = subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=args.dir, check=False)
    if done.returncode != 0:
        print("sign_release: files differ from SHA256SUMS; nothing signed", file=sys.stderr)
        return 1
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                            check=True).stdout.strip()
    keys = args.keys.expanduser()
    try:
        if load_public(keys)["key_id"] != normalize_key_id(args.expect_key_id):
            raise RecordError(f"the key in {keys} is not the one in RELEASE-KEY-ID; nothing signed")
        record = sign(make_release_bundle("pqdocket", __version__, commit, files), keys, ask_passphrase(keys))
        if not args.no_stamp:
            for line in add_stamps(record):
                print(f"  {line}")
        write_release_signature(record, args.dir / SIGNATURE_FILE)
    except RecordError as exc:
        print(f"sign_release: {exc}", file=sys.stderr)
        return 1
    print(f"Signed {len(files)} files as {SIGNATURE_FILE} with release key {format_key_id(record['signer']['key_id'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
