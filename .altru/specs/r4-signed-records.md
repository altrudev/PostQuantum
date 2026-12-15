# R4 - Signed evidence records
Date: 2026-12-15   Size: Big   Status: draft (waiting for Val's pick of signing approach)

## Goal
`pqdocket check` can produce one self-contained record of its verdicts. The operator signs it
with their own key, it is dated by outside time stamps, and anyone can check it offline: in a
browser by opening the file, or on the command line, without pqdocket installed.

## What the user sees
- `pqdocket keygen` makes the operator's signing key (stored locally, never sent anywhere).
- `pqdocket check --sign` (or `pqdocket record`) writes `pqdocket-record.html` plus
  `pqdocket-record.json` (the same bundle, for machines).
- Opening the HTML (file://, no network) shows the verdicts, scope, gaps and limitations, and a
  verification panel: content hash OK, signature OK (key ID shown), time stamps OK and their
  times, and a red banner if anything was changed.
- `pqdocket verify record.html` (and a documented openssl-only command) gives the same answer.
- Opt-in `--stamp` adds FreeTSA (RFC 3161) and OpenTimestamps proofs; these are the only network
  calls, and only the record's hash is sent.

## Bundle (content-hashed)
Canonical JSON (sorted keys, UTF-8, no floats) of: verdicts, claims evaluated, scope, scan
summary, pqdocket version, rule-set hash, created time, operator key ID. Signature(s) are over
`"pqdocket-record-v1\n" + sha256(canonical bundle)` (domain separated). Time stamps cover the
same hash. The HTML embeds the bundle, signatures, stamps, public key(s) and verifier code.

## Signing approach - Val to pick
A. Hybrid Ed25519 + ML-DSA-65 (both must verify), as in PWX. Post-quantum from day one, and the
   PQ tool's own records practise what it checks. Browser: Ed25519 via WebCrypto, ML-DSA-65 via
   a vendored, pinned noble-post-quantum build inlined into the page (PWX already audited 0.7.1).
   CLI signing/verifying: shell out to OpenSSL >= 3.5 (has both); no new Python dependency.
   Cost: needs OpenSSL 3.5 to sign; page is ~100 KB larger.
B. Ed25519 only now, ML-DSA-65 added in R4.1. Smallest and simplest; WebCrypto only, no
   vendored JS. Cost: records signed now are not quantum-safe and need re-signing later.
C. ML-DSA-65 only. Quantum-safe, one algorithm. Cost: no classical fallback if an ML-DSA
   implementation bug appears; same OpenSSL 3.5 and vendored-JS needs as A.
Recommendation: A.

## Time stamps
- FreeTSA token embedded and verified offline in the page (RSA via WebCrypto, pinned FreeTSA root),
  reusing PWX spike/lib/pwx-tsa.mjs logic. Its signature is classical, so it dates the record only
  until large quantum computers exist; the record says so.
- OpenTimestamps proof embedded; the page checks the hash path and shows "pending" or the Bitcoin
  block height; full Bitcoin check is done on the CLI with `ots verify` if installed. Reuse PWX
  spike/lib/pwx-ots.mjs.

## Constraints
- Python stdlib only at runtime; signing and verifying via the `openssl` binary (version checked).
- Page: one HTML file, no network, no CDN, CSP `default-src 'none'`, scripts inline with hashes.
- Operator key only; ALTRU.dev never signs or vouches for verdicts (DECISIONS 2026-12-05).
- Private key file mode 0600; never printed, never in a record.
- Versions to confirm when building: OpenSSL 3.5 ML-DSA CLI flags, browser WebCrypto Ed25519
  support (Chrome, Firefox, Safari), noble-post-quantum current release vs PWX's audited 0.7.1.

## Acceptance checks
- [ ] Record verifies in Chromium, Firefox and WebKit from file:// with networking off.
- [ ] `pqdocket verify` and the openssl-only recipe agree with the page on good and bad records.
- [ ] Tampering with any byte of the bundle, a signature, a key, or a stamp turns the page red and
      the CLI non-zero (tests for each).
- [ ] Backdating: changing created time or swapping in another record's stamp is detected.
- [ ] No private key bytes in any output (test greps records and logs).
- [ ] Without `--stamp`, no network calls (test with networking blocked).

## Out of scope
- Public transparency log (R8); CI gating (R6); signing releases themselves (follow-up: same
  scheme, used by scripts/release.sh).
