# System architecture

```mermaid
flowchart TD
 A[Source / SBOM / Endpoint / Config] --> B[Input adapters]
 B --> C[Discovery engine]
 C --> D[Normalized crypto inventory]
 D --> E[Correlation engine]
 E --> F[Evidence graph]
 F --> G[Quantum relevance classifier]
 G --> H[Risk and migration planner]
 H --> I[Assurance evaluator]
 I --> J[CLI / API / CI / Dashboard / Reports]
 K[Standards registry] --> G
 K --> I
 L[Rule registry] --> C
```

## Components
- Input adapters normalize local source, manifests, SBOMs, certificates, protocol observations, and infrastructure exports.
- Discovery identifies candidate APIs, algorithms, providers, key types, and configuration.
- Correlation links imports, dependencies, call sites, configuration, deployment assets, and services. Inferred links remain distinguishable from observations.
- Evidence graph stores assets, repositories, source locations, operations, algorithms, providers, protocols, findings, tests, decisions, and remediation tasks.
- Classifier separates Shor-relevant public-key mechanisms from symmetric/hash security-margin analysis.
- Risk planner prioritizes by data lifetime, asset criticality, exposure, and migration constraints.
- Assurance evaluator checks explicit claims against evidence requirements; missing evidence remains unknown.

## Interfaces
`DiscoveryAdapter.scan(target) -> CandidateEvidence[]`
`Normalizer.normalize(candidate) -> InventoryRecord`
`Correlator.link(records) -> EvidenceGraph`
`Classifier.classify(record, registry) -> QuantumAssessment`
`AssuranceEvaluator.evaluate(claim, evidence) -> AssuranceDecision`

## Deployment
Start with a local CLI. Reuse the same engine in CI. Add a self-hosted service only when cross-repository history, ownership, or policy management requires it.

## Data handling
Never collect private keys, secret values, or decrypted application data. Store public certificate metadata only. Bound source excerpts and provide redaction before export.
