# R2 — Automatic claims check (`pqdocket check`)
Date: 2026-12-05   Size: Big   Status: done (Val: automatic claims, no typing; signing opt-in)

## Goal
One command that works out which migration claims apply to a project, checks each against the evidence (including attempts to disprove it), and says plainly what is verified, not met, or unknown, with the next step for every gap.

## What the user sees
```
pqdocket check .
```
1. Scans the folder and imports any CBOM files found in it (or given with `--cbom`).
2. Proposes the claims that apply to what it found and saves them to `pqdocket-claims.json` in the folder (`--claims` to choose another path, `--no-save` to skip). Later runs re-check the same claims; setting `"enabled": false` on a claim turns it off without it coming back.
3. Prints one line per claim: Verified / Partly shown / Unknown / Not met, the key evidence, and the next step.
4. `--output verdicts.json` writes the full machine-readable result (schema `schemas/verdicts.schema.json`).
5. Optional typing: `pqdocket claim "api.example.com uses hybrid ML-KEM"` adds a claim the tool can't guess; it echoes the exact claim it understood.

Results are unsigned. Signing is opt-in and arrives with R4; nothing is signed automatically.

## Claim templates (first set)
| Template | Proposed when | Verified only with | Disproof checks |
|---|---|---|---|
| `no-classical-key-establishment` | always (scope: this folder) | no counter-evidence in the lexical scan, in a language-aware CBOM from another tool, and in disproof checks; no skipped or unscanned files | key files (RSA/EC private keys, DH parameters, ssh-rsa keys); build and deploy files the scanner does not read (Dockerfile, .env, Makefile, service files) for `openssl genrsa/dhparam/ecparam`, `ssh-keygen -t rsa/ecdsa`, nginx `ssl_dhparam`/`ssl_ecdh_curve` |
| `uses-ml-kem` | ML-KEM, hybrid ML-KEM or Kyber names found | ML-KEM in a language-aware CBOM with occurrences, plus a provider found in dependency files | pre-standard Kyber names; classical-only TLS group lists offered as fallback |
| `uses-pqc-signatures` | ML-DSA, SLH-DSA or FN-DSA found | as above for signatures; FN-DSA can be at most partly shown (FIPS 206 not final) | pre-standard Dilithium; classical signature algorithms in the same files |
| `negotiates-hybrid-mlkem` | only added by hand (needs an endpoint) | an observed handshake (collector planned for R5) | n/a until R5 |

Verdicts: `verified`, `partial` (some supporting evidence, gaps listed), `unknown` (evidence missing or ambiguous), `not_compliant` (counter-evidence found). Lexical-only evidence can never produce `verified`.

## Constraints
- Standard library only; JSON claim file (no YAML dependency).
- Claims file and imported CBOM files are excluded from the lexical scan (they would match their own words).
- Every next step is a real command or a concrete manual action; planned commands are labelled "planned".
- Deterministic verdicts for the same inputs (apart from the evaluation timestamp).

## Acceptance checks
- [x] `pqdocket check` on a clean folder with no crypto: one claim, `partial` (lexical only), next step names a CBOM tool.
- [x] Folder with ECDH: `not_compliant` with file:line evidence.
- [x] Folder with only RSA (ambiguous use): `unknown`, next step asks to confirm key exchange vs signature.
- [x] RSA private key or DH parameters in a .pem, or `openssl dhparam` in a Dockerfile, found by disproof checks even when the scan is clean.
- [x] ML-KEM found: `uses-ml-kem` proposed; Kyber or a classical fallback group list is reported as counter-evidence.
- [x] Language-aware CBOM with no classical key establishment + clean scan + full coverage: `verified`.
- [x] Claims file created on first run, reused on the second, disabled claims stay off, manual claims kept.
- [x] Plain-English claim parsed to the right template and echoed; unrecognized text gives a clear list of supported claims.
- [x] Verdicts JSON validates against schema; pytest, ruff, mypy clean.

## Out of scope
Signing (R4), endpoint collectors (R5), CI gating and badges (R6), merging assets across tools (R3).
