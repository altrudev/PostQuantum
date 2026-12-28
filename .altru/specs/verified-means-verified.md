# Verified has to be earned
Date: 2026-12-28   Size: Big   Status: built, waiting for review

## Goal
`pqdocket check` says Verified only when evidence the operator vouches for covers everything in scope.

## Constraints
- No new dependencies, no schema change; projects may drop from Verified to Partly shown on upgrade.

## Acceptance checks
- [x] tests/test_verified_meaning.py
- [x] scripts/check.sh green
- [ ] Independent review before merge

## Out of scope
- Naming the checked commit in a signed record; resource limits on hostile files.
