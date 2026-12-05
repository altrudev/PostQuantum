# System architecture

```mermaid
flowchart TD
 A[External CBOMs / Source / Endpoint / Config] --> B[Input adapters]
 B --> C[Discovery engine]
 C --> D[Normalized crypto inventory]
 D --> E[Correlation engine]
 E --> F[Evidence graph]
 F --> G[Quantum relevance classifier]
 G --> H[Risk and migration planner]
 H --> I[Assurance evaluator]
 M[Claims + evidence requirement profiles] --> I
 I --> N[Signed evidence records]
 N --> J[CLI / API / CI / Reports]
 K[Standards registry] --> G
 K --> I
 L[Rule registry] --> C
```

## Components
- Input adapters import CycloneDX CBOMs from external scanners (preferred) and the built-in lexical scanner, plus manifests, certificates, protocol observations, and infrastructure exports.
- Discovery identifies candidate APIs, algorithms, providers, key types, and configuration.
- Correlation links imports, dependencies, call sites, configuration, deployment assets, and services. Inferred links remain distinguishable from observations.
- Evidence graph stores assets, repositories, source locations, operations, algorithms, providers, protocols, findings, tests, decisions, and remediation tasks.
- Classifier separates Shor-relevant public-key mechanisms from symmetric/hash security-margin analysis.
- Risk planner prioritizes by data lifetime, asset criticality, exposure, and migration constraints.
- Assurance evaluator checks explicit claims against evidence requirement profiles and produces verdicts with gap lists; missing evidence remains unknown. This is the core of the product.
- Evidence records bundle each verdict with its inputs, content-hashed and signed, verifiable offline.

## Interfaces
`DiscoveryAdapter.scan(target) -> CandidateEvidence[]`
`Normalizer.normalize(candidate) -> InventoryRecord`
`Correlator.link(records) -> EvidenceGraph`
`Classifier.classify(record, registry) -> QuantumAssessment`
`AssuranceEvaluator.evaluate(claim, profile, graph) -> Verdict`
`EvidenceRecord.sign(verdict) -> SignedRecord`
`CbomImporter.load(path) -> InventoryRecord[]`

## Deployment
Start with a local CLI. Reuse the same engine in CI. Add a self-hosted service only when cross-repository history, ownership, or policy management requires it.

## Data handling
Never collect private keys, secret values, or decrypted application data. Store public certificate metadata only. Bound source excerpts and provide redaction before export.
