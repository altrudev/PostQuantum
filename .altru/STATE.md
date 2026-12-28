# STATE - PostQuantum (pqdocket)
Updated: 2026-12-28 by chat session on the VPS

## Now
v0.7.1 released 2026-12-28, unsigned. v0.7.0 made Verified something to be earned and tied records to their code; 0.7.1 fixed false alarms on genuine keys.
Signed releases (#15) is merged up to 0.7.1 and will be v0.8.0, the first signed release. Val keeps the USB-stick key for now (docs/RELEASING.md); two-machine co-signing stays a later option.
Waiting on Val: make the key on the stick, commit RELEASE-KEY-ID, put the key ID on altru.dev, and a PostQuantum checkout on prometheus.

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

## Time stamps (2026-12-15/16)
- pqdocket/tsa.py: FreeTSA via `openssl ts` (query, verify with -queryfile, token_out; later -verify -digest -token_in -CAfile pinned root -attime genTime, default trust store emptied via SSL_CERT_DIR/FILE).
- pqdocket/ots.py: Python port of PWX lib/pwx-ots.mjs (parse/serialize/merge/upgrade/check_header/quorum/confirm); net.py: https only, no redirects, caps, short per-address connect (VPS IPv6 is broken: plain urllib hung for minutes).
- Stamps cover SHA-256("pqdocket-stamp-v1\n" + bundle hash + sig hashes), sit outside the signed bundle; `pqdocket stamp` adds/completes them without a key. A failing stamp invalidates the record; pending/unchecked Bitcoin is a note.
- Page: scripts/bundle_js.py (renamed from bundle_noble.py) also bundles vendor/pwx (asn1, tsa, ots; hashes in vendor/pwx/PROVENANCE.json) -> web/stamps.js; page verifies FreeTSA in-browser, shows the Bitcoin block claimed.
- Independent review: 1 HIGH (page went green with Ed25519 unchecked because a FreeTSA pass was counted instead), 5 MEDIUM (openssl lenient vs page strict on tokens; no overall network deadline; TypeError on odd stamp types; calendar upgrades kept unchecked + >4-block proofs read as 'outage'; time wording overclaimed), LOWs (no time floor, misleading notes, sibling .json overwritten, openssl env, docs). All fixed with tests; page green now requires the six named checks.
- Re-check: H1/M1 fixed; fixed M2 rest (whole request incl. headers/TLS under one deadline, sockets closed, daemon DNS thread), N1 absurd accuracy crash (cap 1 h, overflow -> TSAError), N2 CLI stricter than page (tokens may carry only the pinned FreeTSA TSA cert 32e841a9... and root, both sides), N3/N4 sibling merge (shape-checked; Bitcoin parts taken only when confirmed), -attime at genTime, .htm. Unit tests can't reach the network (autouse fixture).
- Final pass: all fixed; new D1 (repeated certificate valid in CLI, refused on page) fixed both sides; D2 timed-out TLS sockets now shut down; D3 pin trade-off documented in VERIFY.md.
- Real end-to-end: record stamped 19:27 UTC, Bitcoin-complete in block 980319, verified online (2 explorers) and in all 3 browsers; both kept as fixtures.

## Next
1. Fold Val's decisions into the guard spec body (T5, Tier D after he confirms; T8 rewrite; merchant-signed total; SMS visual only), then copy the spec into .altru/specs/transaction-guard.md.
2. Build two-machine co-signing (separate system accounts on VPS + prometheus, reproducible-build compare, both signatures required in verify-release, root key statement); clone PostQuantum on prometheus. Then independent review, merge altru/signed-releases, release v0.7.0.
3. Pick the name (TapSeal / ExactTap) after a CIPO + USPTO search.
4. R3 evidence graph (stable fingerprints, verdict diffs).
5. Backlog: structural key/cert findings in `pqdocket check`; exact-path-only exclusion for _is_own_output.

## Signed releases (branch altru/signed-releases, 0.8.0)
- record.verify(kind="verdicts"|"release"): bundle_type is signed, so a release can't pass as verdicts or the reverse. Release bundle: name, version, tag=v+version, commit (40 or 64 hex: this repo uses SHA-256 git objects), artifacts (name, bytes, sha256).
- scripts/sign_release.py (called by release.sh when PQDOCKET_RELEASE_KEYS is set; checks against RELEASE-KEY-ID before publishing); `pqdocket verify-release FOLDER --key-id`; `pqdocket stamp release-signature.json` completes Bitcoin (json only, no page).
- Tested live with a throwaway key on the v0.6.0 files (not uploaded).
- Review: 2 HIGH (unlisted files in the folder ignored -> now every file must be signed, a package must match; key readable while the stick is mounted -> passphrase-protected keys, build before plugging in, stop agents, docs honest), 4 MEDIUM (SHA256SUMS now signed + notes lead with verify-release; tag/commit/created_at printed + --version; FreeTSA stamp required + --signed-before for retired keys; VERIFY.md release steps + verdict bundle_type check), LOWs (early RELEASE-KEY-ID check, key must match before signing, fullmatch, exact bundle keys, name fixed, wording).
- Waiting on Val: key on encrypted USB (pqdocket keygen --passphrase), then RELEASE-KEY-ID + altru.dev.

## Direction change (2026-12-20): PostQuantum grows into the transaction guard
- Spec (Docs): https://claude.ai/artifact/2WcYBrumaTQ7K847sh5PPs ; Val's decisions are noted in its last section, NOT yet folded into the body.
- Decided: guard lives in this repo, pqdocket = its connection (post-quantum transport) checker; core in Go; user confirms the real, merchant-signed total on the guard's own card every time (no preset limits); SMS only as a visual match, never the confirmation; propose verifier partners via the Federation.
- Recommended, Val's "Ok" ambiguous - confirm: T5 classical-only origins allowed with a receipt note (downgrades denied); Tier D devices run with reduced protection and say so.
- T8 to rewrite: no denial of a user-confirmed payment just for being unusual; only unusual + another warning sign. State the gap: a user talked into paying a scammer can't be fully stopped with zero prompts.
- Open: delay budget (proposed: no noticeable delay vs a card tap, measure on S22 Ultra); name (TrueTap rejected: true-tap.com is an NFC/crypto auth company; TapSeal and ExactTap pass a web check, .com for sale, CIPO/USPTO not searched).
- Release signing plan changed: two machines (VPS + prometheus) build independently, sign only if byte-identical, both signatures required; each key in its own system account; Val's stick key = offline root that only names the machine keys. Not built. It replaces the PQ-02 agent check and the stick-per-release step on altru/signed-releases.

## DDC Radial + RadialD audit (2026-12-20, ~/audit/pq-ddc-20261220 on the VPS)
RadialD weak-link bound before fixes: agent shell on prometheus (assurance 0.39, conditional_execution). Fixed with regression tests:
- PQ-01 untracked files shipped under a signed commit -> release.sh refuses untracked files and builds from `git archive $commit` (same wheel/sdist file lists).
- PQ-02 agents run as the signing user -> sign_release.py refuses while agent/remote-shell processes run (/proc scan, fails closed; PQDOCKET_AGENT_PATTERNS adds); `--preflight` runs before the stick prompt.
- PQ-03 plain keys could sign -> both key files must be encrypted (record.keys_fully_encrypted).
- PQ-04 commit read after the pause -> commit captured at build, passed as --commit, HEAD + clean re-checked before signing and tagging; tag points at $commit.
- PQ-07 hidden --allow-unstamped removed from the public CLI; dry runs use scripts/verify_dry_run.py (not in the wheel).
- Open: PQ-05 build backend (hatchling>=1.27) and dev tools unpinned; evidence doesn't record the backend version.

## Gotchas
- sign_release.py refuses to run from any agent shell (Lullwire, altru-remote-agent): the real signing must be typed by Val in a local terminal on prometheus. Prometheus has no PostQuantum checkout yet.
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
