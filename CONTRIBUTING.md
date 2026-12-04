# Contributing

Keep discovery, classification, risk, and assurance separate. Add positive and negative fixtures for every rule. Include false-positive/false-negative notes. Cite primary sources for registry changes. Never turn `detected` into `verified` without defined evidence requirements. Do not collect secrets or private keys.

Development:
```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
mypy src
```

PR checklist: tests; docs/limitations; standards source checked; no secrets; schema changes versioned; false-positive behavior considered.
