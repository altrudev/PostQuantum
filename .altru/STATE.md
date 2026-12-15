# STATE - PostQuantum (pqdocket)
Updated: 2026-12-15 by chat session on the VPS (~/PostQuantum)

## Now
0.4.0 merged to main (PR #11, not yet released). R4 signing built on branch altru/r4-signed-records -> 0.5.0: keygen, check --sign, sign, verify, self-checking HTML record. Outside time stamps (F2) are the next R4 slice.

## Last session (2026-12-15)
- Val picked R4 approach A: hybrid Ed25519 + ML-DSA-65, both must verify.
- src/pqdocket/record.py: canonical bundle, key ID, sign/verify via openssl >= 3.5 (no Python deps).
- src/pqdocket/web/: record.html/css, verify.js, noble-ml-dsa.js (built by scripts/bundle_noble.py from vendor/noble, hashes = PWX's audited noble 0.7.1 copies).
- Page: CSP default-src 'none' + script/style hashes, textContent only; red/amber/green status; key-ID pin box.
- scripts/browser_check.py: 7 good/tampered records x Chromium/Firefox/WebKit offline, all match the CLI.
- docs/VERIFY.md OpenSSL-only recipe is executed by tests/test_record.py.
- Independent review (Val OK'd): 2 HIGH (CLI said Valid/'same code' for a page with a comment-hidden forged checker or record; JSON/HTML polyglot skipped the page check), 5 MEDIUM (small-order Ed25519 keys accepted; record/page markers hid project files from scans; unchecked stamps shown; page had no canonical check; '<!--<script>' in an unsigned field froze the page), several LOW. All fixed with regression tests:
  - verify: kind by extension; .html must equal render_html(record) byte-for-byte; strict record shape (exact fields, int version, empty stamps, duplicate keys/NaN refused); prints signed verdicts.
  - Ed25519 small-order/non-canonical keys refused (Python, JS, VERIFY.md recipe); key ID is full SHA-256; canonical check in the page; payload escapes < > &; page starts as 'Not checked'.
  - Content-based exclusion of record files removed; every excluded file is named in the verdict limits.
  - Re-review: all earlier findings fixed; new MEDIUM (a saved record counted as PQC-signing evidence in later scans) fixed by excluding only strictly well-formed records (exact shape / exact page), named in limits; JS now refuses lone surrogates, >64-level nesting and non-verdict bundles like Python; pages compared without newline translation.
  - keygen in a private temp folder + rename, refuses shared folders; write_record never replaces non-record files; empty --key-id refused.

## Next
1. Val merges PR #12 (review + re-review done, all findings fixed).
2. F2 stamps: FreeTSA + OpenTimestamps, opt-in --stamp, reuse PWX spike/lib/pwx-tsa.mjs / pwx-ots.mjs.
3. Release 0.5.0 with scripts/release.sh --publish when Val says; then sign releases with the same scheme.

## Gotchas
- VPS has Python 3.12 and 3.14 only; 3.11 and 3.13 are not checked locally (check.sh says so).
- `pqdocket check` does not yet use the new structural key/cert findings; it still uses its own disproof grep (KEY_PATTERNS). Wire them in when touching check.
- pytest addopts already has -q; don't pass -q again or the pass count disappears.
- Rules are hardcoded in rules.py; standards/registry.yaml is not loaded by code yet.
- Unknown key OIDs (e.g. composite ML-DSA drafts) produce no finding yet.
- Repo settings: use gh on the VPS (signed in as altrudev).
- Releases are not signed yet (R4 signing exists now; wiring it into release.sh is a follow-up).
- Pre-existing: _is_own_output still skips any .json naming pqdocket as tool/scanner/generator; now at least listed in the limits. Consider exact-path-only exclusion.
- Pages from one pqdocket version fail `verify` under another (exact-render rule); the .json copy still verifies.
- Record page is ~230 KB, mostly the noble bundle (includes curves/abstract/modular.js via fft).
- Browser check uses ~/PWX/spike/.venv (Python Playwright matching the installed browsers); other playwright copies on the VPS have mismatched browser revisions.
- `pqdocket verify` needs openssl 3.5+; PQDOCKET_OPENSSL overrides the binary.
