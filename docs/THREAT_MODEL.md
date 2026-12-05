# Threat model

## Assets
Source code; cryptographic inventory; infrastructure metadata; findings; migration plans; CI credentials; standards and rule registries.

## Boundaries
Filesystem to scanner; scanner to report; CI runner to Git provider; future API to tenant data; future probe to external endpoint.

| Threat | Impact | Control |
|---|---|---|
| Malicious repository content | Crash/resource exhaustion | Never execute code; size limits; safe path handling |
| Secret in report excerpt | Credential exposure | No secret-value collection; bounded excerpts; redaction |
| False negative | Exposure missed | Coverage reporting, unknown state, regression corpus |
| False positive | Trust erosion | Confidence, context correlation, reasoned suppressions |
| Poisoned registry | Incorrect assessment | Version pinning, provenance, reviewed updates |
| Compromised CI token | Repository compromise | Read-only least privilege and short-lived credentials |
| Malicious endpoint | Probe abuse | Explicit allowlist, bounded non-invasive probes |
| Report tampering | Invalid audit evidence | Content hashes; signed attestations in later release |
| Implied endorsement by tool authors | Users or third parties treat a verdict as vouched for by the project | Records signed only with the operator's key; authors never sign verdicts; disclaimer in every record |
| Misleading readiness claim | Unsafe decisions | Scoped claims, evidence requirements, no blanket score |

## Requirements
No execution of scanned code. No symlink traversal outside scan root by default. Exclude VCS metadata and dependency caches. Bound file size. Network disabled unless explicitly enabled. No private-key collection. Scanner/rule versions visible in every report.

## Residual risk
Lexical detection is incomplete and context-poor. The initial release is discovery assistance only, never the sole basis for approval or compliance assertions.
