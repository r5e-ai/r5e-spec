# Archived Pre-A12 (`v2-sha256`) Conformance Cases

This directory preserves the 162 historical Provenance v2 conformance cases generated prior to Amendment A12 (`r5e.suite/cnsa2-v1`).

These cases use SHA-256 references, Ed25519/ES256 signatures, single-root parentless `Endorsement` and `Revocation` envelopes, and `ChainStarted` records without a `suite` field. Under Amendment A12, shipped verifiers default exclusively to `r5e.suite/cnsa2-v1` with **no silent legacy fallback**; these archived cases MUST NOT be treated as expected-passing under `r5e.suite/cnsa2-v1`.

Active `r5e.suite/cnsa2-v1` conformance vectors live in [`../../cases/`](../../cases/).
