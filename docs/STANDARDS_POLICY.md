# Standards registry policy

## Source hierarchy
1. Published NIST FIPS and NIST publications.
2. Official NIST project pages and standards-body publications.
3. IETF RFCs and Internet-Drafts, with draft status explicit.
4. Vendor documentation for implementation-specific behavior.
5. Secondary sources for context only.

## Status vocabulary
`finalized_standard`, `published_guidance`, `selected_for_standardization`, `draft`, `experimental`, `deprecated`, `unknown`.

Every entry records stable ID, name, primitive type, status, standard/draft ID, authoritative URL, last-checked date, and implementation notes. Changes require review and tests. Never silently promote a draft or selected algorithm to finalized status.

Initial NIST standards: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205). Verify current revisions before release.
