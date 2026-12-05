# DECISIONS - PostQuantum
- 2026-12-05: Open core. Apache-2.0 for code and schema, CC BY 4.0 for docs and standards registry; names/logos not licensed; future hosted/enterprise features under separate terms outside this repo - because security users must be able to audit the rules, and Apache needs no contributor agreement for an open-core model.
- 2026-12-05: Position PostQuantum as the assurance layer (claims -> evidence -> signed verdicts), importing discovery via CycloneDX CBOM instead of competing with CBOMkit, Keylens, xgrep and commercial scanners - because plain discovery is crowded and nobody proves scoped claims.
- 2026-12-05: CLI name `pqcheck` must change before release (taken on PyPI by another PQC scanner). Candidates: pqwitness, pqdocket.
- 2026-12-05: Product/CLI name `pqdocket` (repo stays PostQuantum) - free on PyPI; a docket is a case file, which avoids implying the authors vouch.
- 2026-12-05: Signature features F1-F9 added to roadmap; priority F1 self-verifying record, F4 next step per gap, F6 release evidence; then F3 disproof-first verdicts.
- 2026-12-05: Operators sign their own evidence records; authors/ALTRU.dev never sign or vouch for verdicts.
- 2026-12-05: Release evidence (F6) = stdlib script + GitHub build provenance attestation (Sigstore, keyless) in the release workflow; actions pinned to commit SHAs.
