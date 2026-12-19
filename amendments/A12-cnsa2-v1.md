# Amendment A12: CNSA 2.0 Cryptographic Suite Revision (`r5e.suite/cnsa2-v1`)

**Status:** Ratified (2026-12-03)  
**Suite Identifier:** `r5e.suite/cnsa2-v1`  
**Scope:** Provenance v2 (`r5e.provenance-export/v2`) cryptographic suite, kind definitions, wire schemas, authority-path quorum rules, cross-suite citations, and conformance vectors.

## Settled Rules Replaced or Amended

Under `r5e.suite/cnsa2-v1`, this amendment replaces or amends the following prior Provenance v2 rules:

1. **Algorithm registry (A4 §2, VERIFY-V2 §2.3):** Replaces `ed25519` and `es256` with NIST FIPS 204 `ml-dsa-87` and retains `es384` solely for hardware-backed root keys bounded by the post-quantum quorum invariant (§3).
2. **Hash algorithm and reference grammar (VERIFY-V2 §2.2, §2.3, §2.6):** Moves content references, evidence references, event references, key identifiers, and RFC 9162 Merkle trees from SHA-256 to SHA-384 (`sha384`, 48 bytes / 96 lowercase hexadecimal characters).
3. **Envelope signature count on root quorum acts (A4 §1, VERIFY-V2 §2.4a, §6.2 step 4):** Replaces single-root issuance on parentless `Endorsement` (`L0`) and direct root-signed `Revocation` with multi-signature root-quorum envelopes (`1..=16` signatures) validated against authenticated root-set revisions (§4).
4. **Root standing and tenure (A6 Slice 2 §4.3.1–§4.3.2):** Replaces per-key root tenure alone with authenticated root-set revisions $R_i$, uniform root quorum (`R1`), the post-quantum root-set quorum invariant, and the threshold envelope cap $1 \le k \le 16$.
5. **Definitions and wire schemas:** Replaces hardcoded `sha256` regexes and hardcoded `keys[].algorithm` enums across all 28 base kind definitions and all 5 wire schemas with hash-neutral and algorithm-neutral grammar so future suite revisions do not require kind-definition republishing; adds required `ChainStarted.body.suite`, `minimum: 1` / `maximum: 16` on `threshold` in `Deployment` and `RootsChanged`, and optional `Checkpoint.body.crossSuiteCitations`.

---

## 1. Genesis-Declared Cryptographic Suite Revision

Every chain declares its immutable cryptographic suite revision in the required top-level field `ChainStarted.body.suite`.

| Suite Revision | Hash Algorithm | Digest Length | Role-Based Signature Algorithms | Reference / Key ID / Merkle Grammar |
| --- | --- | --- | --- | --- |
| `r5e.suite/cnsa2-v1` *(sole default in shipped verifiers)* | `sha384` | 48 bytes (96 lowercase hex) | Roots: `ml-dsa-87`, `es384` *(subject to §3 PQ invariant)*; all other signers and keys: `ml-dsa-87` only | `<scheme>:sha384:<96 hex>`, `key:<alg>:sha384:<96 hex>`, RFC 9162 SHA-384 |

### 1.1 No Silent Legacy Fallback

On the default `r5e.suite/cnsa2-v1` verifier profile:

- For every opened `provenance.r5e.io/v2/ChainStarted` record, Layer 1 emits a `suite` finding (`layer: 1`, `subject: record.ref`, `check: "suite"`), evaluated immediately after envelope identity checks (and independently of whether the kind definition is cached or carried):
  - If `body` is not an object, or `body.suite` is absent or not a non-empty string: `failed`, `code: "missing_suite_revision"`, `about: null`.
  - If `body.suite` is a non-empty string other than `"r5e.suite/cnsa2-v1"`: `failed`, `code: "unsupported_suite_revision"`, `about: body.suite`.
  - If `body.suite == "r5e.suite/cnsa2-v1"`: `ok`, `code: "ok"`, `about: "r5e.suite/cnsa2-v1"`.
- In Layer 2 `start` validation (A6 Row 5), a failed `suite` finding fails the start record (`invalid_start_record`, `about: null`), leaving zero active roots.
- Shipped `r5e.suite/cnsa2-v1` verifiers NEVER fall back to legacy `v2-sha256` / `ed25519` / `es256` when `suite` is omitted or absent. Historical pre-A12 archives require an explicitly selected opt-in historical profile and an explicitly trusted legacy SHA-256 genesis, never an automatic default.
- When a bundle carries no `ChainStarted` record (such as standalone single-record or profile-mode bundles), no `suite` finding is emitted and the verifier strictly enforces `r5e.suite/cnsa2-v1`.
- The top-level `report.start` object retains its 6 fields (`chain`, `deployment`, `headCapturedAt`, `headRef`, `headSeq`, `stream`).

### 1.2 Bootstrap Commitment

A reader pinning `trustedChain = Deployment.ref` (`evidence:sha384:<96 hex>`) commits transitively to `Deployment.previous == Deployment.body.accepts == ChainStarted.ref` (`evidence:sha384:<96 hex>`), which commits to `ChainStarted.body.suite`. No second out-of-band suite pin is required. The verifier recomputes all digests, enforces immutable suite semantics locally, preserves independent publisher trust for definitions, and rejects any reference, key identifier, or signature inside the chain that violates the chain's suite (`failed`).

### 1.3 Hash-Neutral Kind Definitions and Wire Schemas

All 28 base kind definitions in `definitions/` and all 5 wire schemas in `schemas/` use hash-neutral and algorithm-neutral grammar:

| Grammar Element | Pattern |
| --- | --- |
| `BytesRef` | `^bytes:[a-z0-9-]+:[0-9a-f]+$` |
| `EvidenceRef` | `^evidence:[a-z0-9-]+:[0-9a-f]+$` |
| `EventRef` | `^event:[a-z0-9-]+:[0-9a-f]+$` |
| `ExactRef` | `^(evidence\|bytes\|event):[a-z0-9-]+:[0-9a-f]+$` (wire schemas: `^(?:evidence\|bytes\|event):[a-z0-9-]+:[0-9a-f]+$`) |
| `KeyID` | `^key:[a-z0-9-]+:[a-z0-9-]+:[0-9a-f]+$` |
| `Digest` (Merkle root / proof sibling) | `^[a-z0-9-]+:[0-9a-f]+$` |
| `DefinitionRef` | `^bytes:[a-z0-9-]+:[0-9a-f]+#[a-z0-9.-]+/v[0-9a-z]+/[A-Za-z0-9]+$` |
| `keys[].algorithm` (`schemas/export.schema.json`) | `^[a-z0-9-]+$` |
| `ChainStarted.body.suite` | `^[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9-]*$` |

The verifier enforces the active suite's exact hash tag (`sha384`) and digest length (`96` lowercase hex characters) across:

- **Top-level export arrays (§3 wire shape):** `seals[]`, `checkpoints[]`, `omissions[].ref`, `keys[].keyid` (hash tag and length only, leaving `keys[].algorithm` to Layer 1 `signature` checks so dropped algorithms emit `unsupported_algorithm`), `publicationProofs[].{targetProfileRef,commitment,proofRef}`, `proofs[].{record,seal,siblings[]}`, and `scope.at[].event`. Any non-`sha384` value fails closed at Layer 1 `shape` with `malformed_bundle`. (`records[].ref`, `records[].envelope.signatures[].keyid`, and `blobs[].ref` remain hash-neutral at §3 so Layer 1/2 `identity`, `signature`, and `content_hash` emit record/blob-level findings.)
- **Record envelopes, profiles, epoch manifests, and definition-validated bodies:** every base or custom pattern-constrained string carrying a typed reference (`bytes:`, `evidence:`, `event:`, `chain:`), key identifier (`key:`), or hash-tagged digest (`sha256:`, `sha384:`, etc.) MUST match the active suite's `sha384` (96 lowercase hex) and suite key algorithms (`ml-dsa-87` / `es384`), failing Layer 2 `body` with `body_does_not_match_definition`. Typed foreign-suite references are permitted **strictly** inside top-level `provenance.r5e.io/v2/Checkpoint.body.crossSuiteCitations[*].{chain,root,seal}` (§5) — never on any other kind, custom definition, or nested property.

Signature algorithm enforcement (`ml-dsa-87` and root-only `es384`) is applied in Layer 1 `signature` checks (`unsupported_algorithm` / `algorithm_not_allowed_for_role`) and Layer 2 `body` checks (`keyBytes` and non-root body key fields), rather than rejecting dropped-algorithm `KeyID` syntax at the wire-schema envelope or profile layer.

### 1.4 References, Key Identifiers, and RFC 9162 Merkle Trees (`sha384`)

- **Content references:** `bytes:sha384:<hex(SHA-384(raw_bytes))>` (96 lowercase hex).
- **Evidence references:** `evidence:sha384:<hex(SHA-384(canonical_payload_bytes))>` (96 lowercase hex).
- **Event references:** `event:sha384:<96 lowercase hex>`.
- **Key identifiers:**
  ```text
  keyid = "key:" || alg || ":sha384:" || hex(SHA-384(uvarint(len(alg)) || alg || raw_pk))
  ```
  where `uvarint` is unsigned LEB128 (`len("ml-dsa-87") = 9` -> `0x09`; `len("es384") = 5` -> `0x05`).
- **RFC 9162 Merkle tree:**
  ```text
  leaf(d)    = SHA-384(0x00 || d)
  node(l, r) = SHA-384(0x01 || l || r)
  ```
  where `d` is the 48-byte digest extracted from `evidence:sha384:<96 hex>`. Merkle roots and proof siblings are encoded `sha384:<96 lowercase hex>`.

### 1.5 Core & Provenance Pinning, Namespace-Scoped Extension Trust, and R5E Endorsement Visibility

To guarantee that no bundle or third-party publisher can redefine Core or Provenance while allowing readers to choose which extension publishers or exact extension revisions to trust for each namespace:

1. **Core & Provenance Frozen Digest Pin (`core.r5e.io/*` & `provenance.r5e.io/*`):** Every record in `core.r5e.io/*` or `provenance.r5e.io/*` MUST carry a `schemaRef` equal to the verifier's built-in frozen base definition digest for the active suite (`definitions/index.json` for `r5e.suite/cnsa2-v1`, or the frozen pre-A12 SHA-256 table under opt-in `v2-sha256`). Any `core.r5e.io/*` or `provenance.r5e.io/*` record whose `schemaRef` differs from the frozen base digest — whether from a bundle blob OR from ANY `--trusted-publisher` — fails closed immediately:
   - Layer 2 `body`: `result: "failed"`, `code: "core_definition_mismatch"`, `about: schemaRef` (never `incomplete`).
   - Layer 2 `start` (for start stream / `RootChangeApproval`): `failed / invalid_start_record` (`about: null`) or `failed / invalid_root_change_approval` (`about: null`).
   - Layer 2 `authority` (both profile-mode and root-authority mode, excluding start-exempt kinds in root-authority mode): `result: "failed"`, `code: "core_definition_mismatch"`, `about: schemaRef`.
   - `DefinitionPublished` entries attempting to rebind any `core.r5e.io/*` or `provenance.r5e.io/*` kind away from the frozen suite digest are ignored.
2. **Code-Level Core 11 Signer Bindings (Defense-in-Depth):** Verifiers independently enforce envelope signature counts (`signature_count_differs_from_definition`), required signer-to-body bindings, and embedded public-key derivations (`body_does_not_match_definition`) directly in verifier code for all 11 interpreted core `provenance.r5e.io/v2/*` kinds:
   - `ChainStarted`: `len(sigs) == 1`, `sigs[0] == body.bootstrap`, `keyid(body.bootstrapKey) == body.bootstrap`.
   - `Deployment`: `len(sigs) == 2`, `sigs[0] == body.bootstrap`, `sigs[1] == body.claimedBy`.
   - `RootsChanged` (`quorum` and `recovery`): `len(sigs) == 1`, `sigs[0] == body.signer`, `keyid(body.signerKey) == body.signer` (`quorum` approvals live on off-stream `RootChangeApproval` records).
   - `RootChangeApproval`: `len(sigs) == 2`, `sigs[0] == body.root`, `sigs[1] == body.custodianKey`, `keyid(body.custodianPublicKey) == body.custodianKey`.
   - `Endorsement`: `sigs[0] == issuer`; if `body.parent` is present, `len(sigs) == 1`; if parentless (`L0`), `1 <= len(sigs) <= 16` under `r5e.suite/cnsa2-v1` (enforced by R1 quorum in `authority`).
   - `Revocation`: `sigs[0] == issuer`, `1 <= len(sigs) <= 16` under `r5e.suite/cnsa2-v1` (delegated revocations require `len == 1` and `ml-dsa-87`; direct root revocations require R1 quorum in `authority`).
   - `Succession`: `len(sigs) == 2`, `sigs[0] == body.predecessor`, `sigs[1] == body.successor`, `keyid(body.successorKey) == body.successor`.
   - `Badge`: `len(sigs) == 2`, `sigs[0] == issuer`, `sigs[1] == body.subject`, `keyid(body.subjectKey) == body.subject`.
   - `EpochSeal`, `Checkpoint`, `DefinitionPublished`: `len(sigs) == 1`, `sigs[0] == issuer`.
3. **Namespace-Scoped Extension Trust:** For non-base extension kinds (neither `core.r5e.io/*` nor `provenance.r5e.io/*`), definitions resolve from bundle `blobs[]` or reader-installed definitions (`--definitions-dir`). A reader's `--trusted-publisher <keyid>=<namespace,...>` pin authenticates ONLY kinds in `<namespace>` (or subdomains `*.<namespace>`) and NEVER redefines `core.r5e.io/*` or `provenance.r5e.io/*`. A bare `--trusted-publisher <keyid>` pin without `=<namespace,...>` scopes that publisher to all non-base extension namespaces (still never redefining `core.r5e.io/*` or `provenance.r5e.io/*`); readers SHOULD prefer explicit `=<namespace,...>` scoping. An extension record's definition is **authenticated** iff its `publication` finding is `ok` under the reader's namespace-scoped publisher pins OR its exact `schemaRef` is locally installed. When an extension record's definition is NOT authenticated under the reader's pins, its signature and body still verify, and Layer 2 `authority` reports authority as unestablished (`code: "unauthenticated_definition"`, `about: schemaRef`, `result: "failed"` if `publication == failed`, else `"incomplete"` — never `ok`, never trusting `requiresAuthority: false`).
4. **Definition Revision & Separate R5E Endorsement Visibility (`report.definitions`):** R5E endorsement of an extension revision is a separate claim backed exclusively by cryptographic evidence (`DefinitionPublished`) signed by a key pinned via `--r5e-endorser` (`r5eEndorsers`) — distinct from `--trusted-publisher` so customer authority under a trusted third-party publisher succeeds cleanly (`exit 0`) even without R5E endorsement, and R5E endorsement alone does not override the reader's publisher pins. Whenever a bundle contains at least one opened non-base extension record, the canonical report includes a top-level `"definitions"` array (omitted when empty), deduplicated by `(kind, schemaRef)` and sorted by `(kind, schemaRef)` UTF-8 byte order, where each entry carries `kind`, `schemaRef`, `r5eEndorsed` (`true|false`), and `r5eEndorsementRef` (`null` or the lowest UTF-8 verified R5E `DefinitionPublished` record reference). Note that `r5eEndorsed: false` means strictly that R5E endorsement was not established in this verification check (for example, no R5E endorsement evidence was carried in the bundle or no matching `--r5e-endorser` anchor was pinned) — it is not a claim that R5E never endorsed that definition revision.

---

## 2. Signature Algorithm Wire Specifications

### 2.1 `ml-dsa-87` (NIST FIPS 204)

| Parameter | Normative Requirement |
| --- | --- |
| Algorithm tag | `ml-dsa-87` |
| Public key (`pk`) | Exact **2,592 bytes** raw FIPS 204 `pkEncode` bytes (strict padded base64 in JSON) |
| Signature (`sig`) | Exact **4,627 bytes** raw FIPS 204 `sigEncode` bytes (strict padded base64 in JSON) |
| Signed message `M` | Exact DSSEv1 PAE bytes (`"DSSEv1" SP len(type) SP type SP len(payload) SP payload`) with `payloadType = "application/vnd.r5e.provenance-evidence+json;v=2"` |
| FIPS 204 context `ctx` | Empty byte string `ctx = ""` (0 bytes). DSSEv1 PAE already domain-separates `M`. |
| External-$\mu$ signing | **Permitted for signers:** signers (including HSMs offering external-$\mu$) MAY compute $\mu = \mathrm{SHAKE256}(\mathrm{SHAKE256}(pk, 64) \mathbin{\|} 0x00 \mathbin{\|} 0x00 \mathbin{\|} M, 64)$ externally and sign $\mu$. The resulting signature verifies under standard `ML-DSA.Verify(pk, M, sig, "")` over the original DSSEv1 PAE `M`. **HashML-DSA is not registered.** |
| Randomness | Live signers SHOULD use **hedged** FIPS 204 signing. Conformance vectors use **deterministic** signing (`rnd = 0^32`) for bit-for-bit reproducibility. |
| Admissibility & verification | `pk` MUST be exact 2,592 bytes (`key_mismatch` in Layer 1 / `keyBytes` failure in Layer 2 otherwise). `sig` MUST be exact 4,627 bytes and pass full FIPS 204 `sigDecode`, hint canonicality (strictly increasing indices per polynomial, total weight $\le \omega = 75$, trailing index-count consistency), and $\|\mathbf{z}\|_\infty < \gamma_1 - \beta$ (`bad_signature` on any violation; verifiers MUST never panic on malformed input). |

### 2.2 `es384` (ECDSA P-384 over SHA-384)

- **Public key:** Exact **97 bytes**, uncompressed SEC1 encoding (`0x04 || X || Y`), verified to lie on NIST P-384 (`key_mismatch` otherwise).
- **Signature:** Exact **96 bytes**, raw big-endian `r || s`, with $1 \le r < n$ and low-S normalization $1 \le s \le \lfloor n / 2 \rfloor$, verified over SHA-384 of the DSSEv1 PAE message (`bad_signature` otherwise). DER encoding is never accepted on the wire.
- **Role boundary:** `es384` is CNSA 1.0, not CNSA 2.0; it is permitted exclusively as a hardware-token root stopgap under §3 and can never authorize any root or operational act alone.

### 2.3 Dropped Algorithms

`ed25519` and `es256` are absent from `r5e.suite/cnsa2-v1`. Any signature or key using an algorithm outside `{"ml-dsa-87", "es384"}` fails Layer 1 `signature` with `unsupported_algorithm` and fails Layer 2 `keyBytes` / body checks with `body_does_not_match_definition`.

---

## 3. Role-Based Algorithm Rules, Envelope Cap, and PQ Quorum Invariant

### 3.1 Role Restrictions

In `r5e.suite/cnsa2-v1`, **`es384` is permitted ONLY** for root keys listed in `Deployment.body.roots[*]` or `RootsChanged.body.roots[*]` and ONLY in the following signer positions:

1. `provenance.r5e.io/v2/RootsChanged` — Signer 1 (`signer`), ONLY when `body.authorization == "quorum"`.
2. `provenance.r5e.io/v2/RootChangeApproval` — Signer 1 (`root`) ONLY (never Signer 2 `custodianKey`).
3. `provenance.r5e.io/v2/Endorsement` — Any signer, ONLY when `body.parent` is absent (parentless `L0`).
4. `provenance.r5e.io/v2/Revocation` — Any signer on a direct root-signed revocation (enforced under R1 in Layer 2 `authority`; delegated non-root revocations MUST use `ml-dsa-87`).

Every other signer and key field MUST be **`ml-dsa-87` ONLY**, including:

- `ChainStarted`: `bootstrap`, `bootstrapKey`, `publisher` (Signer 1).
- `Deployment`: `bootstrap` (Signer 1), **`claimedBy` (Signer 2 — zero `es384`-claimed genesis)**, `custodians[*].key`, `recoveryKeys[*]`.
- `RootsChanged`: `custodians[*].key`, `recoveryKeys[*]`, and `signer` / `signerKey` when `authorization == "recovery"`.
- `RootChangeApproval`: `custodianKey`, `custodianPublicKey` (Signer 2).
- `Endorsement`: `subject` (and Signer 1 when `parent` is present).
- `Badge`: Signer 1 (`issuer`), Signer 2 (`subject`, `subjectKey`).
- `EpochSeal`, `DefinitionPublished`, `Principal`, `Succession`, `RetentionHoldRelease`, and all workload/operational kinds: ALL signers and key fields.

Violations produce:

- **Layer 1 `signature`** (`subject: record.ref`, `about: sig.keyid`): `failed`, `code: "algorithm_not_allowed_for_role"`.
  Exact Layer 1 `signature` evaluation order for each signature `(pos, sig_kid, sig_bytes)`:
  1. `sig_kid` algorithm not in `{"ml-dsa-87", "es384"}` -> `failed`, `unsupported_algorithm`.
  2. `sig_kid` algorithm == `"es384"` in a disallowed signer position -> `failed`, `algorithm_not_allowed_for_role`.
  3. `sig_kid` hash tag != `"sha384"` or hex digest length != 96 -> `failed`, `key_mismatch`.
  4. Key not present in bundle `keys[]` -> `incomplete`, `missing_key`.
  5. Carried `key.algorithm` not in `{"ml-dsa-87", "es384"}` -> `failed`, `unsupported_algorithm`.
  6. `compute_keyid_sha384(key.algorithm, key.bytes) != sig_kid` -> `failed`, `key_mismatch`.
  7. Cryptographic signature verification fails -> `failed`, `bad_signature`.
  8. Otherwise -> `ok`, `ok`.
- **Layer 2 `body`** (`subject: record.ref`, `about: null`): after schema, definition, and `session_differs_from_body` checks, any non-root body key field using `es384` produces `failed`, `code: "algorithm_not_allowed_for_role"`.

### 3.2 Threshold Envelope Cap and PQ Root-Set Quorum Invariant

Enforced at `Deployment` (start Row 11 / 11a) AND on every `RootsChanged` (start Row 20 / 20a — **both `quorum` AND `recovery` paths**):

1. **Envelope Cap:** $1 \le k \le 16$, where $k = \text{body.threshold}$. Enforced via `minimum: 1`, `maximum: 16` in `Deployment.json` and `RootsChanged.json` (`body_does_not_match_definition` + `start` Row 5 `invalid_start_record`) and as defense-in-depth in start-stream terms validation (`invalid_deployment_terms`). Matching the 16-signature DSSE envelope cap ensures an admitted deployment can never brick `L0` issuance.
2. **PQ Quorum Invariant:** Let $n_{\text{es384}}$ be the count of entries in `body.roots` with `publicKey.algorithm == "es384"`. Every root set MUST satisfy:
   $$n_{\text{es384}} < k$$
   Equivalently, every valid $k$-sized subset of `roots` contains **at least one `ml-dsa-87` root**.
   - At `threshold: 1`, $n_{\text{es384}} = 0$ (pure `ml-dsa-87` roots only).
   - At `threshold: 2` with `[R_hw (es384), R_pqc (ml-dsa-87)]`, $n_{\text{es384}} = 1 < 2$ is valid; every quorum requires both keys.
   - Any `Deployment` or `RootsChanged` (`quorum` or `recovery`) with $n_{\text{es384}} \ge k$ fails Layer 2 `start` (immediately after terms validation, before checking `authorization`) with:
     - `layer: 2`, `subject: record.ref`, `check: "start"`, `result: "failed"`, `code: "insufficient_pq_root_quorum"`, `about: null`.

---

## 4. Uniform Root Quorum (`R1`) and Authenticated Root-Set Revisions

### 4.1 Layer 2 Signature-Count Rule (Amends VERIFY-V2 §6.2 Step 4)

Under `r5e.suite/cnsa2-v1`:

- Parentless `provenance.r5e.io/v2/Endorsement` (`body.parent` absent) and `provenance.r5e.io/v2/Revocation` admit `1..=16` signatures in Layer 2 `body` validation (exact quorum membership and threshold are enforced in Layer 2 `authority`).
- Delegated `Endorsement` (`body.parent` present) and all other kinds require exact `len(envelope.signatures) == definition.signatures` (`signature_count_differs_from_definition` otherwise).

### 4.2 Authenticated Root-Set Revisions ($R_i$) and Mandatory Chain Pinning

Because a threshold-only `RootsChanged` can raise `threshold` (for example `1 -> 2`) while keeping `roots` identical, per-key tenure alone cannot determine the applicable threshold. Under `r5e.suite/cnsa2-v1`, **deployment/root-authority verification MUST anchor on `--trusted-chain` (`trustedChain`)** — standalone `--trusted-root` without `--trusted-chain` (and empty `--trusted-root` / `--establish-authority`) is rejected as an invalid trust configuration (CLI exit code `2` / input error; no unvouched carried start streams and no synthetic threshold inference). By contrast, standalone capture-profile inspection (`--trusted-profile`, such as single-record bundles verified against a reader-pinned capture profile without authenticating a deployment head) does not establish root-authority revisions and does not require `--trusted-chain`:

- **Under `trustedChain` alone (start established through contiguous start records $S_2, \dots, S_m$, $m \ge 2$):** Each start-stream state $S_i$ defines an authenticated root-set revision:
  $$R_i = \bigl(\text{ref} = S_i.\text{ref},\; \text{roots} = S_i.\text{body.roots}[*].\text{key},\; \text{threshold} = S_i.\text{body.threshold},\; \text{admitted\_at} = S_i.\text{capturedAt},\; \text{superseded\_by} = S_{i+1}\text{ or }\text{null}\bigr)$$
- **Under `trustedChain` combined with non-empty `trustedRoots`:** The verifier authenticates $S_2, \dots, S_m$ under `trustedChain` identically (never weakening the chain's threshold or quorum), and additionally requires every pinned root in `trustedRoots` to be present in the authenticated head root set $S_m.\text{body.roots}[*].\text{key}$. If any pinned root is absent from $S_m$'s root set, $S_m$'s `start` finding fails closed with `result: "failed"`, `code: "pinned_root_not_in_chain"`, `about:` the lowest missing pinned root (UTF-8 byte order), `report.start` is omitted, and zero revisions are admitted (`revisions = []`).

### 4.3 Evaluating Quorum-Checked Root Acts (`L0` Endorsement & Direct Root Revocation)

Let `act` be a parentless `Endorsement` (`L0`) or a direct root-signed `Revocation` (whose `target` hangs from a carried chain reaching a parentless `L0` issued by a root in $\bigcup R_i.\text{roots}$). Let `signers = act.envelope.signatures[*].keyid` (with `signers[0] == act.issuer`), and `all_known_roots = union(R_i.roots)`.

Evaluate in exact order:

1. **Issuer standing:** If `signers[0]` is not in `all_known_roots` -> `failed`, `code: "no_standing"`, `about: signers[0]`.
2. **Strict revision membership (zero stray/non-member co-signers):** Let `member_revs = [R_i where set(signers) <= R_i.roots]`. If `member_revs` is empty -> `failed`, `code: "no_standing"`, `about:` the lowest `k` in `signers` not in `all_known_roots` (byte order), or if all are in `all_known_roots`, the lowest `k` in `signers[1:]` (byte order).
3. **Admission instant:** Let `admitted_revs = [R_i in member_revs where instant(act.capturedAt) >= instant(R_i.admitted_at)]`. If `admitted_revs` is empty -> `failed`, `code: "not_covered"`, `about: null`.
4. **Verified quorum threshold:** Let `all_sigs_ok = all(signature_finding(act, k) == "ok" for k in signers)`, and `quorum_revs = [R_i in admitted_revs where all_sigs_ok and len(signers) >= R_i.threshold]`. If `quorum_revs` is empty -> `failed`, `code: "quorum_not_met"`, `about: null`.
5. **Supersession and qualifying seal:**
   - If any $R_i \in \text{quorum\_revs}$ has `superseded_by == null` -> `ok`, `code: "ok"`, `about: L0.issuer` (for `L0`) / `about: target` (for `Revocation`).
   - Otherwise let $R_{\text{latest}}$ be the revision in `quorum_revs` with the latest `admitted_at` and $E = R_{\text{latest}}.\text{superseded\_by}$ (whether $E$ rotated keys or changed `threshold` with identical keys):
     - If `act` is covered by a qualifying seal (§4.4) with `instant(seal.capturedAt) < instant(E.capturedAt)` -> `ok`, `code: "ok"`, `about: L0.issuer` / `about: target`.
     - Else if `instant(act.capturedAt) >= instant(E.capturedAt)` -> `failed`, `code: "ended"`, `about: E.ref`.
     - Else (`instant(act.capturedAt) < instant(E.capturedAt)`) -> `incomplete`, `code: "time_rests_on_the_signer"`, `about: E.ref`.

**Delegated and subject revocations:** A `Revocation` with `len(signers) == 1` and `alg(signers[0]) == "ml-dsa-87"` retains existing A5 single-signer semantics when `signers[0]` is a non-root issuer of `target`, a non-root ancestor of `target`, or `target`'s subject (or a non-root `Succession` stand-in). A `Revocation` with `len(signers) > 1` is evaluated exclusively as a direct root-signed revocation under steps 1–5 above. A `Revocation` ends its `target` for downstream records only when its own `body` is `ok`, all its `signature` findings are `ok`, and its entitlement resolves to `ok`.

### 4.4 Qualifying Seals Under Root-Set Revisions

Adapting A6 Slice 2 §4.4 to authenticated root-set revisions $R_i$, an `EpochSeal` `S` qualifies when:

1. All of `S`'s `signature` findings are `ok`, `S`'s `seal_chain` finding is not `failed`, and `S` covers the target record (`epoch == ok` with manifest listing it, or `membership == ok`);
2. `S.issuer` has a valid chain covering `S` at `S.capturedAt` whose links have no entitled `Revocation` ending and no non-root `Succession` hand-over at any time; and
3. Either that chain's `L0` satisfies a matching revision $R_i$ with `superseded_by == null`, or `S.issuer` (not ended by `Revocation` or non-root `Succession`) also holds an unbroken `EpochSeal` chain covering `S.body.stream` whose `L0` satisfies a matching revision $R_i$ with `superseded_by == null`.

### 4.5 Complete Authority-Path Matrix

| Authority Path | Governing Rule (`r5e.suite/cnsa2-v1`) | Required Keys & Signers | Single-Algorithm (`es384`) Break Resistance |
| --- | --- | --- | --- |
| 1. `Deployment` (`seq = 2`) | Signed by `bootstrap` (Signer 1) + `claimedBy` (Signer 2); $1 \le k \le 16$ and $n_{\text{es384}} < k$. | `bootstrap`: `ml-dsa-87`; `claimedBy`: **`ml-dsa-87` declared root**; `custodians[*].key` & `recoveryKeys`: `ml-dsa-87` only. | Protected (`claimedBy` is `ml-dsa-87`, reader pins `Deployment.ref`). |
| 2. Quorum `RootsChanged` (`seq >= 3`) | Proposer root + $k$ distinct `(root, custodianKey)` `RootChangeApproval` pairs; successor satisfies $1 \le k \le 16$ and $n_{\text{es384}} < k$. | Quorum requires $\ge 1$ `ml-dsa-87` root; all `custodianKey`s `ml-dsa-87` only. | Protected ($n_{\text{es384}} < k$). |
| 3. Recovery `RootsChanged` (`authorization: "recovery"`) | Single signature by a pre-declared, unspent key in `P.body.recoveryKeys`; successor satisfies $1 \le k \le 16$ and $n_{\text{es384}} < k$. | `ml-dsa-87` only. Remains the sole single-key root-replacement path; physical offline cold custody MUST be documented before production genesis. | Protected (pure `ml-dsa-87`). |
| 4. Parentless `Endorsement` (`L0`) | R1 Uniform Quorum over authenticated root-set revisions $R_i$ (§4.3); zero stray co-signers; seal $< E.\text{capturedAt}$ if superseded. Delegated `Endorsement` requires exact 1 `ml-dsa-87` signature. | $\ge R_i.\text{threshold}$ distinct roots of $R_i$ (forcing $\ge 1$ `ml-dsa-87` root); `subject` is `ml-dsa-87` only. | Protected ($n_{\text{es384}} < k$). |
| 5. Direct Root-Signed `Revocation` | R1 Uniform Quorum over authenticated root-set revisions $R_i$ (§4.3); zero stray co-signers. Delegated/subject `Revocation` retains 1 `ml-dsa-87` signature. | $\ge R_i.\text{threshold}$ distinct roots of $R_i$ (forcing $\ge 1$ `ml-dsa-87` root). | Protected ($n_{\text{es384}} < k$). |
| 6. `Badge`, `EpochSeal`, `DefinitionPublished`, Workload Records | Standard A5/A8/A9 rules. | Pure `ml-dsa-87` only. | Protected (pure `ml-dsa-87`). |

### 4.6 Optional Deployment Pattern: Delegated Operator Shut-Off

Deployments requiring fast single-key revocation of an online gateway key without invoking the root quorum MAY use existing A5 delegation without changing any protocol rule:

- Roots (quorum) endorse the sealer key `S` directly for `EpochSeal` (`roots [quorum] -> S`).
- Roots (quorum) separately endorse an intermediate `ml-dsa-87` operator key `O` (`mayEndorse: true`), explicitly excluding `EpochSeal` and scoping `O`'s `kinds`, `streamPrefixes`, `actorPrefixes`, and validity window.
- `O` endorses the online gateway key `G` (`O -> G`, giving `G` no alternate authority path) and can revoke `O -> G` with a single `ml-dsa-87` signature.

Exact security trade-offs:

- `O` is not a stop-only key; it can issue in-scope grants and exercise rights covered by its own endorsement.
- A compromised `O` can backdate a revocation (`e < s`) of `O -> G`, causing `authority` findings on `G`'s records to fail (`ended`), even when sealed.
- Because `O` is neither issuer, ancestor, subject, nor successor of `roots -> S`, `O` cannot revoke `S`: `S`'s seals remain qualifying under §4.4, so record inclusion in `S`'s Merkle tree remains independently verifiable. For an honest post-seal revocation (`e > s`), `S`'s qualifying seal establishes shown-to-precede (`ok`).
- Deployments that omit `O` carry zero single-key repudiation path.

---

## 5. Cross-Suite Historical Citations and Future Algorithm Retirement

### 5.1 Typed Cross-Suite Citation on `Checkpoint`

`provenance.r5e.io/v2/Checkpoint` defines an optional `crossSuiteCitations` array (non-empty when present, unique items) allowing a `cnsa2-v1` checkpoint to cite a sealed head on a chain governed by another cryptographic suite revision. Each entry binds:

- `suite` (required): cited suite revision string (for example `r5e.suite/v2-sha256`).
- `chain` (required): cited chain name (`^evidence:[a-z0-9-]+:[0-9a-f]+$`).
- `stream` (required): cited stream URI.
- `treeSize` (required): positive integer leaf count ($\ge 1$).
- `root` (required): hash-tagged Merkle root (`^[a-z0-9-]+:[0-9a-f]+$`).
- `seal` (optional): `EpochSeal` reference on the cited chain (`^evidence:[a-z0-9-]+:[0-9a-f]+$`).

Top-level `provenance.r5e.io/v2/Checkpoint.body.crossSuiteCitations[*]` is the **only** location where foreign-suite hash tags (such as `sha256`) are permitted inside a `r5e.suite/cnsa2-v1` bundle; custom extension kinds or nested properties named `crossSuiteCitations` MUST NOT receive this exemption and MUST fail `body_does_not_match_definition`. A foreign digest inside a checkpoint is a typed citation only and never authorizes any new record.

### 5.2 Cryptographic Claim and Verifier Finding

A fresh `cnsa2-v1` signature citing a foreign digest proves commitment **only as of the new signing point**; establishing pre-cutover existence requires an independently retained external anchor held prior to cutover.

For every opened `provenance.r5e.io/v2/Checkpoint` record whose `body` finding is `ok` and whose `body.crossSuiteCitations` is present, a citation-only `cnsa2-v1` verifier emits one finding per citation entry:

- `layer`: `3`
- `subject`: `checkpoint.ref`
- `check`: `"cross_suite_citation"`
- `result`: `"incomplete"`
- `code`: `"cross_suite_membership_unchecked"`
- `about`: `"chain:" + entry.chain + "/" + entry.root`

Verifiers MUST NOT present a citation-only check as verified membership in the cited tree.

### 5.3 Future Algorithm Retirement Principles

Because `RootsChanged` is authorized by prior root keys, a sequence cutoff alone cannot prevent an attacker who breaks a retired algorithm from forking `RootsChanged` offline. Future mid-chain algorithm retirements rely on a caller-pinned external witness checkpoint retained before trust was lost, keeping four properties distinct in reports: (1) tree membership, (2) prefix continuity up to the retained witness anchor, (3) witness retention time versus signer timestamp, and (4) historical signer authenticity versus strict key-inventory rejection.

---

## 6. Summary of New and Amended Verification Findings

| Layer | Check | Result | Code | `about` | Condition |
| --- | --- | --- | --- | --- | --- |
| 1 | `shape` | `failed` | `malformed_bundle` | `null` | Top-level export array (`seals[]`, `checkpoints[]`, `omissions[].ref`, `keys[].keyid`, `publicationProofs[]`, `proofs[]`, `scope.at[].event`) violates `sha384` (96 hex) |
| 1 | `suite` | `ok` | `ok` | `"r5e.suite/cnsa2-v1"` | `ChainStarted.body.suite == "r5e.suite/cnsa2-v1"` |
| 1 | `suite` | `failed` | `missing_suite_revision` | `null` | `ChainStarted.body.suite` absent or not a non-empty string |
| 1 | `suite` | `failed` | `unsupported_suite_revision` | `body.suite` | `ChainStarted.body.suite` unrecognized |
| 1 | `signature` | `failed` | `unsupported_algorithm` | `sig.keyid` | Algorithm outside `{"ml-dsa-87", "es384"}` |
| 1 | `signature` | `failed` | `algorithm_not_allowed_for_role` | `sig.keyid` | `es384` used in a disallowed signer position (§3.1) |
| 2 | `body` | `failed` | `core_definition_mismatch` | `schemaRef` | `core.r5e.io/*` or `provenance.r5e.io/*` record `schemaRef` does not match the verifier's frozen base definition digest (§1.5) |
| 2 | `body` | `failed` | `algorithm_not_allowed_for_role` | `null` | `es384` used in a disallowed non-root body key field (§3.1) |
| 2 | `start` | `failed` | `insufficient_pq_root_quorum` | `null` | `Deployment` or `RootsChanged` (`quorum` or `recovery`) violates $n_{\text{es384}} < k$ |
| 2 | `start` | `failed` | `pinned_root_not_in_chain` | missing root `keyid` | Combined `--trusted-chain` + `--trusted-root` pin includes a root absent from the authenticated head root set (§4.2) |
| 2 | `authority` | `failed` | `core_definition_mismatch` | `schemaRef` | `core.r5e.io/*` or `provenance.r5e.io/*` record attempted to use a non-frozen definition (§1.5) |
| 2 | `authority` | `failed` / `incomplete` | `unauthenticated_definition` | `schemaRef` | Non-base extension record relies on a definition not authenticated under the reader's namespace-scoped publisher or installed pins (§1.5) |
| 2 | `authority` | `failed` | `quorum_not_met` | `null` | Parentless `Endorsement` (`L0`) or direct root `Revocation` fails verified quorum threshold |
| 3 | `cross_suite_citation` | `incomplete` | `cross_suite_membership_unchecked` | `"chain:" + chain + "/" + root` | Typed cross-suite citation on `Checkpoint` with unchecked foreign tree membership |

---

## 7. Conformance Corpus, Legacy Archives, and Scope Boundaries

- **Active Conformance Corpus (`cases/`):** Contains 85 `r5e.suite/cnsa2-v1` conformance vectors (`case.json`, `bundle.json`, `expected-report.json`) with real FIPS 204 ML-DSA-87, P-384 ES384, SHA-384 digests, RFC 9162 SHA-384 Merkle proofs, locally generated FIPS 204 ML-DSA-87 structural/boundary negatives (including a mathematically consistent discriminating `||z||_inf >= gamma1 - beta` signature where `c_tilde' == c_tilde` holds bit-for-bit), R1 quorum / revision-change vectors, external-$\mu$, cross-suite citation vectors, extension-kind and arbitrary-pattern foreign-hash rejections, top-level export array suite-hash enforcement, frozen Core/Provenance digest pin & sealed two-reader namespace-scoped extension trust (trusted-publisher, wrong-namespace, zero-publisher-pin, and separate R5E endorsement visibility over RFC 9162 SHA-384 Merkle-sealed bundles), custom-definition missing-field non-panic coverage, and combined `trustedChain + trustedRoots` pinning. Every case in `cases/` executes against the default `r5e.suite/cnsa2-v1` verifier profile.
- **Upstream NIST ACVP Primitive Vectors (`vectors/nist-acvp-ml-dsa-87-sigver.json`):** Contains 30 verbatim upstream NIST ACVP `ML-DSA-87` `sigVer` vectors (`tgId=5` external pure and `tgId=11` internal external-$\mu$) pinned to `usnistgov/ACVP-Server` `RELEASE/v1.1.0.44` (`c719d09ba78c58c8a2083f0967c23fafb2e088bc`) with full upstream SHA-256 provenance.
- **Upstream C2SP Wycheproof Primitive Vectors (`vectors/wycheproof-ml-dsa-87-verify.json`):** Contains 42 verbatim upstream C2SP Wycheproof `ML-DSA-87` `verify` vectors (14 valid, 28 invalid, selected from 241 upstream tests across 14 of 26 upstream `testGroups` to cover all 13 Wycheproof flags and every upstream verification edge-case family, with exact group-by-group `tcId` selection criteria recorded in `provenance.selectionCriteria`) pinned to `C2SP/wycheproof` commit `20b256949ea8f21a11375619b1825027ca0668bd` (Apache License 2.0, upstream `testvectors_v1/mldsa_87_verify_test.json` SHA-256 `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14`).
- **Historical Legacy Archives (`legacy/v2-sha256/cases/`):** Retains the pre-A12 `v2-sha256` conformance cases as historical reference only. None of those cases are expected to pass under the default `r5e.suite/cnsa2-v1` verifier profile.
- **Explicit Scope Boundaries:** Transport TLS termination (hybrid PQ key exchange on gateway termination), FIPS 140-3 module certification, and client-side E2EE envelopes (HPKE) are tracked separately outside this Core/Provenance suite amendment.
