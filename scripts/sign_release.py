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
from pqdocket.cli import write_release_signature
from pqdocket.record import RecordError, add_stamps, format_key_id, make_release_bundle, sign
from pqdocket.release import SIGNATURE_FILE

SIGNED = ("*.whl", "*.tar.gz", "release-evidence.json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--no-stamp", action="store_true")
    args = parser.parse_args(argv)
    files = sorted({f for pattern in SIGNED for f in args.dir.glob(pattern) if f.is_file()})
    if not any(f.suffix == ".whl" for f in files) or not (args.dir / "release-evidence.json").is_file():
        print("sign_release: the wheel, sdist and release-evidence.json must be in --dir", file=sys.stderr)
        return 1
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                            check=True).stdout.strip()
    try:
        record = sign(make_release_bundle("pqdocket", __version__, commit, files), args.keys.expanduser())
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
