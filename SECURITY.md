# Security policy

This is an early-stage local source scanner, not a certification or production approval mechanism. Do not publish exploit details in public issues. Report vulnerabilities privately through GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** (https://github.com/altrudev/PostQuantum/security/advisories/new).

Never include private keys, credentials, customer source, or confidential production reports in public issues. Only the latest development branch is currently supported.

## Verifying a release
From v0.7.0, each release also includes `release-signature.json`: the release's files (by size
and SHA-256) and source commit, signed with the maintainer's release key (Ed25519 and the
post-quantum ML-DSA-65, both must verify) and time-stamped by FreeTSA and in Bitcoin through
OpenTimestamps. Download the files and the signature into one folder, then:

```bash
pqdocket verify-release . --key-id "$(cat RELEASE-KEY-ID)"   # --online also checks the Bitcoin stamp
```

Take the key ID from more than one place: `RELEASE-KEY-ID` in this repository and the copy on
altru.dev. Someone who took over only one of them could not make both agree. The release key
signs pqdocket releases only; it never signs anyone's verdicts.

Without pqdocket, the OpenSSL-only steps in docs/VERIFY.md check `release-signature.json` the same
way (it is a pqdocket record), then `sha256sum` the files against the hashes inside.

### Releases up to v0.6.0
Each GitHub release includes `release-evidence.json` (the release's own evidence record: commit, test results, rule set, schema and artifact hashes) and `SHA256SUMS`. Releases are built and checked on the maintainer's machine with `scripts/release.sh`, not in hosted CI. Check downloaded files with:

```bash
sha256sum -c SHA256SUMS
```

Releases up to v0.6.0 are not signed.

The evidence record describes the pqdocket release only. It is not an assessment of any system pqdocket scans.
