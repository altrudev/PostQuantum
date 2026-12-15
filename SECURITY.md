# Security policy

This is an early-stage local source scanner, not a certification or production approval mechanism. Do not publish exploit details in public issues. Report vulnerabilities privately through GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** (https://github.com/altrudev/PostQuantum/security/advisories/new).

Never include private keys, credentials, customer source, or confidential production reports in public issues. Only the latest development branch is currently supported.

## Verifying a release
Each GitHub release includes `release-evidence.json` (the release's own evidence record: commit, test results, rule set, schema and artifact hashes) and `SHA256SUMS`. Releases are built and checked on the maintainer's machine with `scripts/release.sh`, not in hosted CI. Check downloaded files with:

```bash
sha256sum -c SHA256SUMS
```

Releases are not yet signed; signing comes with signed evidence records (roadmap R4).

The evidence record describes the pqdocket release only. It is not an assessment of any system pqdocket scans.
