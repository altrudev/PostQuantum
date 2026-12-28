# Verified has to be earned
Date: 2026-12-28   Size: Big   Status: built, independently reviewed (3 rounds)

## Goal
`pqdocket check` says Verified only when evidence the operator vouches for covers everything in scope.

## Constraints
- No new dependencies, no schema change; projects may drop from Verified to Partly shown on upgrade.

## Acceptance checks
- [x] tests/test_verified_meaning.py
- [x] scripts/check.sh green
- [x] Independent review before merge: 3 rounds, findings fixed with tests/test_review_findings.py

## Out of scope
- Windows and macOS; signing releases.

## Added 2026-12-28
- Signed verdicts carry a fingerprint of the code they are about; `verify --code FOLDER` checks it. Git is never run on the checked folder.
- Hostile files (huge OIDs, repeated record tags, deep nesting, wrong types in a CBOM) can't stall or crash a check - tests/test_hostile_files.py
