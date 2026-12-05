# Security policy

This is an early-stage local source scanner, not a certification or production approval mechanism. Do not publish exploit details in public issues. Use GitHub private vulnerability reporting if enabled, or the maintainer's configured security contact.

Never include private keys, credentials, customer source, or confidential production reports in public issues. Only the latest development branch is currently supported.

## Verifying a release
Each GitHub release includes `release-evidence.json` (the release's own evidence record: commit, test results, rule set, schema and artifact hashes) and a build provenance attestation signed in the release workflow. Verify any downloaded file with:

```bash
gh attestation verify <file> --repo altrudev/PostQuantum
```

The evidence record describes the pqdocket release only. It is not an assessment of any system pqdocket scans.
