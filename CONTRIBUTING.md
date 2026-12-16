# Contributing

Keep discovery, classification, risk, and assurance separate. Add positive and negative fixtures for every rule. Include false-positive/false-negative notes. Cite primary sources for registry changes. Never turn `detected` into `verified` without defined evidence requirements. Do not collect secrets or private keys.

Development:
```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
mypy src
```

Licensing: contributions are accepted under the license of the files they change (Apache-2.0 for code and schemas, CC BY 4.0 for docs and the standards registry). See LICENSING.md.

Before a pull request, run `scripts/check.sh` (lint, type check, tests on every installed Python from 3.11 to 3.14, build, self-scan against the schema). There is no hosted CI.

Releases: bump `__version__` in `src/pqdocket/__init__.py`, merge to `main`, then run `scripts/release.sh` (dry run) and `scripts/release.sh --publish`. It refuses on a dirty tree, a branch other than `main`, failed checks or an existing tag, and publishes the packages with `release-evidence.json` and `SHA256SUMS`.

Signing (full steps, including where the key lives, in [docs/RELEASING.md](docs/RELEASING.md)): set `PQDOCKET_RELEASE_KEYS` to the release key folder; the release is then signed and time-stamped as `release-signature.json`, checked against `RELEASE-KEY-ID` before publishing. `--publish` refuses an unsigned release unless `--unsigned` is given. A few hours later, complete the Bitcoin stamp and upload it again:

```bash
pqdocket stamp release-out/release-signature.json
gh release upload v<version> release-out/release-signature.json --clobber
```

PR checklist: tests; docs/limitations; standards source checked; no secrets; schema changes versioned; false-positive behavior considered.
