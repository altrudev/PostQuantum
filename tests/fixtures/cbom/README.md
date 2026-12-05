# CBOM fixtures

Real CycloneDX CBOMs used to test import and export. Files are unmodified copies.

| Folder | Source | Commit | License |
|---|---|---|---|
| `cbomkit/` | Output of CBOMkit (sonar-cryptography) on Keycloak, Kafka and Flink, from [PQCA/cbomkit](https://github.com/PQCA/cbomkit) `example/` | b1bef14 | Apache-2.0 |
| `cyclonedx-examples/` | Official CBOM examples (CycloneDX 1.6 and 1.7) from [CycloneDX/bom-examples](https://github.com/CycloneDX/bom-examples) `CBOM/` | 7d9172d | CC0-1.0 |

`../cyclonedx-schema/` holds the official CycloneDX JSON schemas (bom 1.6 and 1.7, cryptography definitions, SPDX, JSF) from [CycloneDX/specification](https://github.com/CycloneDX/specification), Apache-2.0, used to validate exported CBOMs offline.
