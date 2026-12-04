# Risk model proposal

Purpose: prioritize investigation and migration, not replace CVSS, predict quantum timelines, or certify compliance.

Dimensions:
- Quantum relevance of primitive and attack model.
- Confidentiality lifetime.
- Asset criticality and impact.
- Exposure and attacker access.
- Migration complexity and interoperability constraints.
- Evidence confidence/completeness.

Do not ship a weighted composite until calibrated on expert-reviewed systems. Initially report dimensions separately. Keep unknown distinct from zero. Preserve raw inputs and explain every contribution. Make weights configurable. Data lifetime is an asset-owner input, never inferred from algorithm choice.

For harvest-now-decrypt-later analysis, record sensitivity, required secrecy period, retention period, ciphertext collection plausibility, key establishment mechanism, and migration lead time.
