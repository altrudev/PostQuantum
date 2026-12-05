# LESSONS - PostQuantum
- v0.2.0 shipped packages named 0.1.0 -> pyproject.toml had its own static version while the release check compared the tag only with __version__ -> version now read from src/pqdocket/__init__.py (hatch dynamic version); release evidence fails if an artifact name lacks the version; CI builds the package on every PR.
