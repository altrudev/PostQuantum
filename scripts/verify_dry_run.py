# SPDX-License-Identifier: Apache-2.0
"""Check a dry-run release signature, which has no time stamp (release.sh dry runs only).

The public `pqdocket verify-release` always requires a FreeTSA stamp and has no switch to skip
it, so nobody can be talked into accepting an undated signature. This maintainer script, which
is not in the wheel, is the only way to check an unstamped one.

Usage: python scripts/verify_dry_run.py <folder> --key-id <RELEASE-KEY-ID> --version <version>
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqdocket.cli import _verify_release
from pqdocket.record import RecordError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args(argv)
    print("DRY RUN: the time stamp is not required here; a published release must have one.")
    try:
        return _verify_release(args.folder, args.key_id, False, None, args.version, None, allow_unstamped=True)
    except RecordError as exc:
        print(f"verify_dry_run: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
