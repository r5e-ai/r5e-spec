# r5e-spec

Normative specifications, hash-neutral kind definitions, wire JSON schemas, and cryptographic conformance test vectors for Provenance v2 (`r5e.provenance-export/v2`) under Amendment A12 (`r5e.suite/cnsa2-v1`: NIST FIPS 204 `ml-dsa-87`, root-only `es384`, and `sha384`).

## Contents

- [`amendments/A12-cnsa2-v1.md`](amendments/A12-cnsa2-v1.md): Ratified normative specification for Amendment A12 (`r5e.suite/cnsa2-v1`), covering genesis-declared suite revisions, hash-neutral grammar, FIPS 204 `ml-dsa-87` wire format, role-based algorithm restrictions, the post-quantum root-set quorum invariant, uniform root quorum (`R1`) over authenticated root-set revisions, and typed cross-suite checkpoint citations.
- [`definitions/`](definitions/): The 28 canonical `r5e.kind-definition/v1` base kind definitions (hash-neutral reference/keyid/digest patterns, required `ChainStarted.body.suite`, `1 <= threshold <= 16` on `Deployment` and `RootsChanged`, optional `Checkpoint.body.crossSuiteCitations`), package manifests (`r5e.core.json`, `r5e.provenance.json`), and `index.json` (`bytes:sha384:` canonical digest map).
- [`schemas/`](schemas/): The 5 hash-neutral wire JSON Schema (2020-12) definitions (`capture-profile.schema.json`, `epoch-manifest.schema.json`, `evidence-envelope.schema.json`, `export.schema.json`, `signed-evidence.schema.json`), with `keys[].algorithm` governed by the active cryptographic suite.
- [`cases/`](cases/): All 64 active `r5e.suite/cnsa2-v1` conformance vector cases (`case.json`, `bundle.json`, `expected-report.json`), including positive chains, hybrid root quorum & `RootsChanged`, delegated operator shut-off (`e < s` and `e > s`), authenticated root-set revision threshold-change cases, external-$\mu$, cross-suite checkpoint citation, role/algorithm rejections, and NIST ACVP / Wycheproof ML-DSA-87 cryptographic negative vectors.
- [`scripts/generate_cnsa2_vectors.py`](scripts/generate_cnsa2_vectors.py): Zero-dependency deterministic generator reproducing all 64 `r5e.suite/cnsa2-v1` cases from fixed seeds.
- [`legacy/v2-sha256/cases/`](legacy/v2-sha256/cases/): Archived pre-A12 (`v2-sha256`) historical conformance cases (162 cases; not run under the default `r5e.suite/cnsa2-v1` verifier profile).
- [`genesis/r5e-api/`](genesis/r5e-api/): Archived pre-A12 founding Block 0 artifacts for `r5e-api` (untouched pending explicit production genesis authorization).
- [`tests/verify_frozen_definitions.py`](tests/verify_frozen_definitions.py): Integrity test suite verifying all 28 base definitions, `definitions/index.json` SHA-384 digests, all 5 wire schemas, all 64 `r5e.suite/cnsa2-v1` conformance cases, archived legacy cases, and untouched Block 0 artifacts.

## Integrity Verification

```sh
python3 tests/verify_frozen_definitions.py
```

## Contributing & License

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Licensed under Apache License 2.0 — see [`LICENSE`](LICENSE).
