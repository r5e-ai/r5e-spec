# r5e-spec

Normative specifications, hash-neutral kind definitions, wire JSON schemas, and cryptographic conformance test vectors for Provenance v2 (`r5e.provenance-export/v2`) under Amendment A12 (`r5e.suite/cnsa2-v1`: NIST FIPS 204 `ml-dsa-87`, root-only `es384`, and `sha384`).

## Contents

- [`amendments/A12-cnsa2-v1.md`](amendments/A12-cnsa2-v1.md): Ratified normative specification for Amendment A12 (`r5e.suite/cnsa2-v1`), covering genesis-declared suite revisions, hash-neutral grammar, FIPS 204 `ml-dsa-87` wire format, role-based algorithm restrictions, the post-quantum root-set quorum invariant, uniform root quorum (`R1`) over authenticated root-set revisions, and typed cross-suite checkpoint citations.
- [`definitions/`](definitions/): The 28 canonical `r5e.kind-definition/v1` base kind definitions (hash-neutral reference/keyid/digest patterns, required `ChainStarted.body.suite`, `1 <= threshold <= 16` on `Deployment` and `RootsChanged`, optional `Checkpoint.body.crossSuiteCitations`), package manifests (`r5e.core.json`, `r5e.provenance.json`), and `index.json` (`bytes:sha384:` canonical digest map).
- [`schemas/`](schemas/): The 5 hash-neutral wire JSON Schema (2020-12) definitions (`capture-profile.schema.json`, `epoch-manifest.schema.json`, `evidence-envelope.schema.json`, `export.schema.json`, `signed-evidence.schema.json`), with `keys[].algorithm` governed by the active cryptographic suite.
- [`cases/`](cases/): All 84 active `r5e.suite/cnsa2-v1` conformance vector cases (`case.json`, `bundle.json`, `expected-report.json`), including 16 positive chains (pure `ml-dsa-87`, hybrid `[ml-dsa-87, es384]`, quorum & recovery `RootsChanged`, delegated operator shut-off `e > s`, pre-change sealed threshold revision, external-$\mu$, combined `trustedChain + trustedRoots`, and two-reader namespace-scoped extension acceptance with and without separate R5E endorsement), 5 incomplete cases (cross-suite checkpoint citation, unsealed/post-cutoff threshold revision, unauthenticated extension definition, and two-reader untrusted-publisher rejection), 49 negative cases (operator backdated revocation `e < s`, R1 uniform quorum & stray co-signers, suite/PQ quorum/threshold/role rejections, top-level export array suite-hash enforcement, custom-definition foreign-hash patterns, forged Core/Provenance definitions including trusted-publisher redefinition attempts, custom-def `RootsChanged` missing `replaces`, and pinned-root mismatch), and 14 locally generated FIPS 204 ML-DSA-87 structural/boundary negative mutations (including a mathematically consistent discriminating `||z||_inf >= gamma1 - beta` vector where `c_tilde' == c_tilde` holds bit-for-bit).
- [`vectors/nist-acvp-ml-dsa-87-sigver.json`](vectors/nist-acvp-ml-dsa-87-sigver.json): 30 verbatim upstream NIST ACVP `ML-DSA-87` `sigVer` test vectors (`tgId=5` external pure `tcId 61..75` and `tgId=11` internal external-$\mu$ `tcId 151..165`; 6 positive, 24 negative) sourced directly from `usnistgov/ACVP-Server` `RELEASE/v1.1.0.44` (commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, upstream `internalProjection.json` SHA-256 `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a`).
- [`vectors/wycheproof-ml-dsa-87-verify.json`](vectors/wycheproof-ml-dsa-87-verify.json): 42 verbatim upstream C2SP Wycheproof `ML-DSA-87` `verify` test vectors (14 valid, 28 invalid, spanning all 13 Wycheproof flags including `InfinityNormViolation`, `BoundaryCondition`, `InvalidHintsEncoding`, `ZeroPublicKey`, `MissingReduction`, and context/length boundaries) sourced directly from `C2SP/wycheproof` (Apache License 2.0, commit `20b256949ea8f21a11375619b1825027ca0668bd`, upstream `testvectors_v1/mldsa_87_verify_test.json` SHA-256 `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14`).
- [`scripts/generate_cnsa2_vectors.py`](scripts/generate_cnsa2_vectors.py): Zero-dependency deterministic generator reproducing all 84 `r5e.suite/cnsa2-v1` cases from fixed seeds.
- [`legacy/v2-sha256/cases/`](legacy/v2-sha256/cases/): Archived pre-A12 (`v2-sha256`) historical conformance cases (162 cases; not run under the default `r5e.suite/cnsa2-v1` verifier profile).
- [`genesis/r5e-api/`](genesis/r5e-api/): Archived pre-A12 founding Block 0 artifacts for `r5e-api` (untouched pending explicit production genesis authorization).
- [`tests/verify_frozen_definitions.py`](tests/verify_frozen_definitions.py): Integrity test suite verifying all 28 base definitions, `definitions/index.json` SHA-384 digests, all 5 wire schemas, all 84 `r5e.suite/cnsa2-v1` conformance cases, all 30 upstream NIST ACVP `ML-DSA-87` `sigVer` vectors, all 42 upstream C2SP Wycheproof `ML-DSA-87` `verify` vectors, archived legacy cases, and untouched Block 0 artifacts.

## Integrity Verification

```sh
python3 tests/verify_frozen_definitions.py
```

## Contributing & License

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Licensed under Apache License 2.0 — see [`LICENSE`](LICENSE).
