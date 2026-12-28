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
A claim reaches `verified` only after the template's disproof checks (classical fallbacks, downgrade paths, alternate endpoints or versions) have run and failed to break it; each attempt is recorded. Missing data never defaults to secure. Conflicts remain visible. Standard name does not prove conformance. Library capability does not prove runtime use. Unit tests do not prove deployment configuration. Every assurance statement lists scope, evidence, date, and limitations.

## Who signs and who vouches
PostQuantum is a tool, not a verifier. The organization that runs it signs its own evidence records with its own key. That signature means "we ran this evaluation, with these inputs and tool versions, on this date, and the record has not changed since". It is not an endorsement by the PostQuantum authors or ALTRU.dev, who never sign, review, or vouch for anyone's verdicts and do not act as an auditor, assessor, or certification body. Anyone relying on a record (customer, auditor, regulator) relies on the organization that signed it, and can re-run the evaluation to check it.

## First claim templates (R2)
Each template names its scope and the evidence required for `verified`. Anything less yields `partial` or `unknown`, with the missing items listed.

| Template | Scope | Required for `verified` | Cannot reach `verified` from |
|---|---|---|---|
| `no-classical-key-transport` | A repository at a commit | Inventory from a language-aware source (CBOM or parser), coverage of every in-scope code file (pointed at by a CBOM the operator supplied, or covered by the operator's recorded statement of what the tool read), no RSA/DH/ECDH key-establishment records in reachable code | Lexical scan alone; partial coverage; a CBOM found in the checked folder; unclassified assets or unreadable keys |
| `uses-mlkem-provider` | A build or release | Dependency/lockfile evidence of an ML-KEM provider with version, parameter set, and a call site linked to it | Manifest entry alone; name match alone |
| `negotiates-hybrid-mlkem` | A named endpoint on a date | Observed handshake showing the hybrid group negotiated (e.g. X25519MLKEM768), server configuration evidence, collector version and allowlist entry | Source or dependency evidence alone |

A verdict is never broader than its template's scope: a verified `negotiates-hybrid-mlkem` for one endpoint says nothing about other endpoints or about signatures.
