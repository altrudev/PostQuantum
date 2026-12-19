# Security policy

This is an early-stage local source scanner, not a certification or production approval mechanism. Do not publish exploit details in public issues. Report vulnerabilities privately through GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** (https://github.com/altrudev/PostQuantum/security/advisories/new).

Never include private keys, credentials, customer source, or confidential production reports in public issues. Only the latest development branch is currently supported.

## Verifying a release
From v0.7.0, each release also includes `release-signature.json`: the release's files (by size
and SHA-256) and source commit, signed with the maintainer's release key (Ed25519 and the
post-quantum ML-DSA-65, both must verify) and time-stamped by FreeTSA and in Bitcoin through
OpenTimestamps. Download the files and the signature into one folder, then:

```bash
pqdocket verify-release . --version 0.7.0 --key-id "$(cat RELEASE-KEY-ID)"   # --online: Bitcoin too
```
The folder must hold only files the signature lists (plus the signature): any other file fails
the check, so a package someone slipped in under another name is caught. An older genuine
release also checks as valid, which is why `--version` is there. A release signature without a
FreeTSA time stamp is refused.

Take the key ID from more than one place: `RELEASE-KEY-ID` in this repository and the copy on
altru.dev. Someone who took over only one of them could not make both agree. The release key
signs pqdocket releases only; it never signs anyone's verdicts.

Without pqdocket, docs/VERIFY.md has OpenSSL-only steps for `release-signature.json` and the
files it lists. `SHA256SUMS` is covered by the signature from v0.7.0; on its own it only catches
damaged downloads, not replaced ones.

Retired release keys and the date they were retired will be listed here. To check a release
signed with a retired key: `pqdocket verify-release ... --key-id <old ID> --signed-before <date>`.

### Releases up to v0.6.0
Each GitHub release includes `release-evidence.json` (the release's own evidence record: commit, test results, rule set, schema and artifact hashes) and `SHA256SUMS`. Releases are built and checked on the maintainer's machine with `scripts/release.sh`, not in hosted CI. Check downloaded files with:

```bash
sha256sum -c SHA256SUMS
```

Releases up to v0.6.0 are not signed.

The evidence record describes the pqdocket release only. It is not an assessment of any system pqdocket scans.
