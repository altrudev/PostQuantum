# Assurance and evidence model

## Finding states
- `detected`: candidate indicator observed; runtime use not established.
- `unknown`: evidence insufficient or contradictory.
- `partial`: some checks passed; claim incomplete.
- `verified`: a defined, scoped claim passed specified tests with recorded evidence.
- `not_compliant`: a specific applicable requirement failed.

`verified` applies only to a named claim, asset, version, and test set; it does not certify the whole system.

## Confidence
- Low: lexical match or ambiguous identifier.
- Medium: API call or dependency reference with context.
- High: correlated operation and execution/configuration path confirmed by a reliable method.

## Evidence fields
Evidence ID; rule/adapter and version; scanner version; asset and source; observation method; timestamp; content hash or stable reference; bounded excerpt/metadata; confidence; limitations; standards reference.

## Example: ML-KEM operational-use claim
Require provider and version, parameter set, reachable application/protocol call path, deployed negotiation/configuration evidence, correctness/interoperability results, and explicit scope/date. A manifest entry alone is insufficient.

## Decision rules
Missing data never defaults to secure. Conflicts remain visible. Standard name does not prove conformance. Library capability does not prove runtime use. Unit tests do not prove deployment configuration. Every assurance statement lists scope, evidence, date, and limitations.
