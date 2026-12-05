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

Releases: bump `__version__` in `src/pqdocket/__init__.py`, merge, then push a tag `v<version>`. The release workflow refuses to publish if the tag and version differ, tests fail, or the tree is dirty, and it publishes `release-evidence.json` with a build provenance attestation.

PR checklist: tests; docs/limitations; standards source checked; no secrets; schema changes versioned; false-positive behavior considered.
