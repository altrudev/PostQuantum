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
- Not done: no independent review of R4 yet (spawning a reviewer needs Val's OK).

## Next
1. Independent review of R4 (spec + diff, try to forge a green page or a valid CLI result) - ask Val.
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
- Record page is ~230 KB, mostly the noble bundle (includes curves/abstract/modular.js via fft).
- Browser check uses ~/PWX/spike/.venv (Python Playwright matching the installed browsers); other playwright copies on the VPS have mismatched browser revisions.
- `pqdocket verify` needs openssl 3.5+; PQDOCKET_OPENSSL overrides the binary.
