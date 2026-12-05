# Licensing

PostQuantum uses an open-core model. The scanner, rules and report schema are open source, and they stay open source.

| What | Where | License |
|---|---|---|
| Code: CLI, scanner, rules, tests | `src/`, `tests/` | [Apache License 2.0](LICENSE) |
| Report schema | `schemas/` | [Apache License 2.0](LICENSE) |
| Documentation | `docs/`, `*.md` | [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/) (`CC-BY-4.0`) |
| Standards registry | `standards/` | [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/) (`CC-BY-4.0`) |

Copyright 2026 Valentyn Rukhaylo (ALTRU.dev).

## Why this split
- Security teams need to read and audit the rules that judge their code, so the engine and rules are Apache-2.0, which includes a patent grant.
- The docs and registry are reference material; CC BY 4.0 lets anyone reuse them with credit.

## Names and logos
The licenses above cover code and content only. They grant no rights to the project names or logos ("PostQuantum", "pqdocket", "ALTRU.dev"). You may say that your work is based on or compatible with this project, but don't present a fork as the official project.

## No warranty, no attestation
The software is provided "as is", without warranties or conditions of any kind (Apache-2.0 sections 7 and 8). Running PostQuantum does not make its authors or ALTRU.dev a verifier, auditor, assessor, or certification body for your systems. Evidence records and verdicts are produced and signed by whoever runs the tool, and that party alone is responsible for statements made with them. The authors do not sign, review, or vouch for any user's records or verdicts.

## Future commercial components
Hosted or enterprise features on the roadmap (for example a GitHub App, a dashboard, or self-hosted enterprise deployment) may be offered under separate commercial terms. They will live outside this repository. Nothing already released here under Apache-2.0 or CC BY 4.0 will be relicensed.

## Contributions
Unless you state otherwise, contributions are submitted under the same license as the files they change (Apache-2.0 section 5 for code, CC BY 4.0 for documentation and the registry).
