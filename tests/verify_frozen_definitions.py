#!/usr/bin/env python3
"""Verify canonical hash integrity of the 28 Amendment A12 (r5e.suite/cnsa2-v1) base
definitions, 5 hash-neutral wire schemas, 85 active cnsa2-v1 conformance vectors,
30 verbatim upstream NIST ACVP ML-DSA-87 sigVer vectors, 42 verbatim upstream C2SP
Wycheproof ML-DSA-87 verify vectors, archived pre-A12 legacy cases, and untouched
historical r5e-api Block 0 artifacts."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITIONS_DIR = REPO_ROOT / "definitions"
SCHEMAS_DIR = REPO_ROOT / "schemas"
CASES_DIR = REPO_ROOT / "cases"
VECTORS_DIR = REPO_ROOT / "vectors"
LEGACY_CASES_DIR = REPO_ROOT / "legacy" / "v2-sha256" / "cases"
GENESIS_DIR = REPO_ROOT / "genesis" / "r5e-api"
AMENDMENTS_DIR = REPO_ROOT / "amendments"

EXPECTED_BLOCK_0_SHA256 = "a706c2bc8e4705e57e316d4549d3d0733290d242aefca3016f80ac824cf0d55a"
EXPECTED_PUBLICATIONS_SHA256 = "b26f95e10df37756cf04217d6a739138e0e188ed3ac3c01214054e19440b13f9"
EXPECTED_CANONICAL_REPORT_SHA256 = (
    "c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed"
)
EXPECTED_CHAIN_REF = (
    "evidence:sha256:7c45caf3de9a3014b662d67c44705b6fdb180c06492abbb9e4a216828ef686c5"
)
EXPECTED_ROOT_KEY_ID = (
    "key:ed25519:sha256:aeb2f4f7d81d87ce8e9f437fa5bada43d41d7cf5badcceffdf37403ddfee53fc"
)
EXPECTED_PUBLISHER_KEY_ID = (
    "key:es256:sha256:2685eeac8d06dd75811f6b14fb45bde55c657957e3adface2ff8b0379c31cc33"
)

EXPECTED_ACTIVE_CASES = 85
EXPECTED_LEGACY_CASES = 162
EXPECTED_ACVP_TESTS = 30
EXPECTED_WYCHEPROOF_TESTS = 42


def compute_key_id_sha256(alg: str, raw_pub: bytes) -> str:
    alg_bytes = alg.encode("ascii")
    assert len(alg_bytes) < 128
    digest = hashlib.sha256(bytes([len(alg_bytes)]) + alg_bytes + raw_pub).hexdigest()
    return f"key:{alg}:sha256:{digest}"


def _reject_float_or_constant(token: str) -> Any:
    raise ValueError(f"Non-integer JSON number or constant forbidden in canonical JSON: {token}")


def _utf16_sort_key(key: str) -> bytes:
    return key.encode("utf-16-be")


def encode_canonical_json(value: Any) -> bytes:
    """RFC 8785 / Core C1 canonical JSON encoding (no floats, UTF-16 code-unit key order)."""
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if type(value) is int:
        return str(value).encode("ascii")
    if type(value) is str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if isinstance(value, list):
        return b"[" + b",".join(encode_canonical_json(item) for item in value) + b"]"
    if isinstance(value, dict):
        items = []
        for k in sorted(value.keys(), key=_utf16_sort_key):
            if type(k) is not str:
                raise TypeError(f"Object key must be str, got {type(k)}")
            k_bytes = json.dumps(k, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            items.append(k_bytes + b":" + encode_canonical_json(value[k]))
        return b"{" + b",".join(items) + b"}"
    raise TypeError(f"Unsupported type for canonical JSON: {type(value)}")


def parse_strict_json(raw: bytes) -> Any:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=no_dups,
        parse_float=_reject_float_or_constant,
        parse_constant=_reject_float_or_constant,
    )


class SpecIntegrityTests(unittest.TestCase):
    def test_a12_normative_spec_document_present(self) -> None:
        doc = AMENDMENTS_DIR / "A12-cnsa2-v1.md"
        self.assertTrue(doc.is_file(), "Missing amendments/A12-cnsa2-v1.md")
        text = doc.read_text(encoding="utf-8")
        self.assertIn("r5e.suite/cnsa2-v1", text)
        self.assertIn("insufficient_pq_root_quorum", text)
        self.assertIn("missing_suite_revision", text)
        self.assertIn("unsupported_suite_revision", text)
        self.assertIn("core_definition_mismatch", text)
        self.assertIn("unauthenticated_definition", text)
        self.assertIn("pinned_root_not_in_chain", text)
        self.assertIn("r5eEndorsed", text)

    def test_all_28_definitions_hash_neutral_canonical_and_match_sha384_index(self) -> None:
        index_map = parse_strict_json((DEFINITIONS_DIR / "index.json").read_bytes())
        self.assertEqual(len(index_map), 28)

        disk_def_files = sorted(
            p for p in DEFINITIONS_DIR.rglob("*.json") if p.parent != DEFINITIONS_DIR
        )
        self.assertEqual(len(disk_def_files), 28)

        sha384_ref_re = re.compile(r"^bytes:sha384:[0-9a-f]{96}$")

        for def_path in disk_def_files:
            rel_kind = def_path.relative_to(DEFINITIONS_DIR).with_suffix("").as_posix()
            self.assertIn(rel_kind, index_map)
            expected_ref = index_map[rel_kind]
            self.assertRegex(expected_ref, sha384_ref_re)

            raw_bytes = def_path.read_bytes()
            self.assertNotIn(b"sha256", raw_bytes, f"Hardcoded sha256 found in {rel_kind}")
            parsed = parse_strict_json(raw_bytes)
            self.assertEqual(parsed["kind"], rel_kind)

            canonical_bytes = encode_canonical_json(parsed)
            self.assertEqual(
                raw_bytes,
                canonical_bytes,
                f"Definition file {rel_kind} is not exact canonical JSON on disk",
            )
            computed_ref = "bytes:sha384:" + hashlib.sha384(canonical_bytes).hexdigest()
            self.assertEqual(computed_ref, expected_ref)

        # Verify A12-specific definition fields
        cs = parse_strict_json((DEFINITIONS_DIR / "provenance.r5e.io/v2/ChainStarted.json").read_bytes())
        self.assertIn("suite", cs["schema"]["properties"])
        self.assertIn("suite", cs["schema"]["required"])
        self.assertEqual(cs["schema"]["properties"]["suite"]["type"], "string")

        for kind_name in ("Deployment", "RootsChanged"):
            doc = parse_strict_json((DEFINITIONS_DIR / f"provenance.r5e.io/v2/{kind_name}.json").read_bytes())
            thresh = doc["schema"]["properties"]["threshold"]
            self.assertEqual(thresh["minimum"], 1)
            self.assertEqual(thresh["maximum"], 16)

        cp = parse_strict_json((DEFINITIONS_DIR / "provenance.r5e.io/v2/Checkpoint.json").read_bytes())
        self.assertIn("crossSuiteCitations", cp["schema"]["properties"])
        self.assertIn("crossSuiteCitations", cp["schema"]["nonEmpty"])

        artifact_ref = index_map["core.r5e.io/v1/Artifact"]
        for ext_kind in ("ModelCall", "ModelResponse", "ToolCall", "ToolResult"):
            doc = parse_strict_json((DEFINITIONS_DIR / f"provenance.r5e.io/v2/{ext_kind}.json").read_bytes())
            self.assertEqual(doc["extends"], artifact_ref)
            self.assertEqual(doc["conformsTo"], [artifact_ref])

        # Verify package manifests are canonical and hash-neutral
        core_raw = (DEFINITIONS_DIR / "r5e.core.json").read_bytes()
        prov_raw = (DEFINITIONS_DIR / "r5e.provenance.json").read_bytes()
        self.assertNotIn(b"sha256", core_raw)
        self.assertNotIn(b"sha256", prov_raw)
        self.assertEqual(core_raw, encode_canonical_json(parse_strict_json(core_raw)))
        self.assertEqual(prov_raw, encode_canonical_json(parse_strict_json(prov_raw)))
        core_ref = "bytes:sha384:" + hashlib.sha384(core_raw).hexdigest()
        prov_parsed = parse_strict_json(prov_raw)
        self.assertEqual(prov_parsed["imports"]["r5e.core"], core_ref)

    def test_all_5_wire_schemas_hash_neutral_and_algorithm_pattern(self) -> None:
        schema_files = sorted(p.name for p in SCHEMAS_DIR.glob("*.schema.json"))
        self.assertEqual(
            schema_files,
            [
                "capture-profile.schema.json",
                "epoch-manifest.schema.json",
                "evidence-envelope.schema.json",
                "export.schema.json",
                "signed-evidence.schema.json",
            ],
        )
        for name in schema_files:
            raw = (SCHEMAS_DIR / name).read_bytes()
            self.assertNotIn(b"sha256", raw, f"Hardcoded sha256 in schemas/{name}")
            sc = parse_strict_json(raw)
            common = sc["$defs"]["common"]["$defs"]
            self.assertEqual(common["BytesRef"]["pattern"], "^bytes:[a-z0-9-]+:[0-9a-f]+$")
            self.assertEqual(common["Digest"]["pattern"], "^[a-z0-9-]+:[0-9a-f]+$")
            self.assertEqual(common["EventRef"]["pattern"], "^event:[a-z0-9-]+:[0-9a-f]+$")
            self.assertEqual(common["EvidenceRef"]["pattern"], "^evidence:[a-z0-9-]+:[0-9a-f]+$")
            self.assertEqual(common["ExactRef"]["pattern"], "^(?:evidence|bytes|event):[a-z0-9-]+:[0-9a-f]+$")
            self.assertEqual(common["KeyID"]["pattern"], "^key:[a-z0-9-]+:[a-z0-9-]+:[0-9a-f]+$")
            if name == "export.schema.json":
                alg_schema = sc["allOf"][0]["properties"]["keys"]["items"]["properties"]["algorithm"]
                self.assertEqual(alg_schema, {"pattern": "^[a-z0-9-]+$", "type": "string"})

    def test_85_active_cnsa2_conformance_vectors_and_162_legacy_archives(self) -> None:
        case_dirs = sorted(p for p in CASES_DIR.iterdir() if p.is_dir())
        self.assertEqual(len(case_dirs), EXPECTED_ACTIVE_CASES)

        legacy_dirs = sorted(p for p in LEGACY_CASES_DIR.iterdir() if p.is_dir())
        self.assertEqual(len(legacy_dirs), EXPECTED_LEGACY_CASES)

        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import generate_cnsa2_vectors as gen

        base_idx, base_defs = gen.load_base_definitions()

        for cdir in case_dirs:
            case_meta = parse_strict_json((cdir / "case.json").read_bytes())
            bundle = parse_strict_json((cdir / "bundle.json").read_bytes())
            expected_rep = parse_strict_json((cdir / "expected-report.json").read_bytes())

            self.assertEqual(case_meta["name"], cdir.name)
            self.assertEqual(bundle["format"], "r5e.provenance-export/v2")
            self.assertEqual(expected_rep["format"], "r5e.provenance-verify-report/v2")

            # Verify findings sort order and summary counts
            findings = expected_rep["findings"]
            sorted_findings = sorted(
                findings,
                key=lambda f: (
                    f["layer"],
                    f["subject"].encode("utf-8"),
                    f["check"].encode("utf-8"),
                    f["code"].encode("utf-8"),
                    (f["about"] or "").encode("utf-8"),
                ),
            )
            self.assertEqual(findings, sorted_findings, f"Findings not sorted in {cdir.name}")
            self.assertEqual(
                expected_rep["summary"],
                {
                    "failed": sum(1 for f in findings if f["result"] == "failed"),
                    "incomplete": sum(1 for f in findings if f["result"] == "incomplete"),
                    "ok": sum(1 for f in findings if f["result"] == "ok"),
                },
            )

            # Re-verify every bundle through the reference A12 verifier
            actual_rep = gen.verify_cnsa2_bundle(bundle, case_meta, base_idx, base_defs)
            self.assertEqual(
                encode_canonical_json(actual_rep),
                encode_canonical_json(expected_rep),
                f"Reference report mismatch for {cdir.name}",
            )

        # Explicitly verify the discriminating z-bound case fails strict FIPS 204 but passes lax (c_tilde match)
        z_bundle = parse_strict_json(
            (CASES_DIR / "mldsa87-fips204-z-bound-discriminating" / "bundle.json").read_bytes()
        )
        key_map = {k["keyid"]: base64.b64decode(k["bytes"]) for k in z_bundle["keys"]}
        tool_rec = [
            r for r in z_bundle["records"]
            if parse_strict_json(base64.b64decode(r["envelope"]["payload"]))["kind"] == "ToolCall"
        ][0]
        p_bytes = base64.b64decode(tool_rec["envelope"]["payload"])
        pae = gen.dsse_pae(gen.DSSE_PAYLOAD_TYPE_V2, p_bytes)
        sig_entry = tool_rec["envelope"]["signatures"][0]
        pk_z = key_map[sig_entry["keyid"]]
        sig_z = base64.b64decode(sig_entry["sig"])
        self.assertFalse(gen.mldsa87_verify(pk_z, pae, sig_z))
        self.assertTrue(gen.mldsa87_verify_lax_no_z_bound(pk_z, pae, sig_z))

        # Explicitly verify two-reader acceptance: Reader A (trusted publisher), Reader B (wrong namespace),
        # and Reader C (zero publisher pins) evaluate the EXACT same sealed bundle bytes with a non-empty
        # RFC 9162 SHA-384 Merkle inclusion proof covering ReleaseAttestation.
        b_trusted = (CASES_DIR / "extension-two-reader-trusted-publisher" / "bundle.json").read_bytes()
        b_untrusted = (CASES_DIR / "extension-two-reader-untrusted-publisher" / "bundle.json").read_bytes()
        b_nopin = (CASES_DIR / "extension-two-reader-no-publisher-pin" / "bundle.json").read_bytes()
        self.assertEqual(b_trusted, b_untrusted)
        self.assertEqual(b_trusted, b_nopin)
        sealed_two_reader = parse_strict_json(b_trusted)
        self.assertEqual(len(sealed_two_reader["seals"]), 1)
        self.assertEqual(len(sealed_two_reader["proofs"]), 1)
        self.assertGreaterEqual(len(sealed_two_reader["proofs"][0]["siblings"]), 1)
        for case_name in (
            "extension-two-reader-trusted-publisher",
            "extension-two-reader-untrusted-publisher",
            "extension-two-reader-no-publisher-pin",
            "extension-two-reader-r5e-endorsed",
        ):
            rep_tr = parse_strict_json((CASES_DIR / case_name / "expected-report.json").read_bytes())
            self.assertEqual(rep_tr["summary"]["failed"], 0, case_name)
            self.assertTrue(
                any(f["layer"] == 3 and f["check"] == "epoch" and f["result"] == "ok" for f in rep_tr["findings"]),
                f"Missing epoch:ok in {case_name}",
            )
            self.assertTrue(
                any(f["layer"] == 3 and f["check"] == "membership" and f["result"] == "ok" for f in rep_tr["findings"]),
                f"Missing membership:ok in {case_name}",
            )
        # Verify Reader B on the sealed R5E-endorsed bundle STILL sees r5eEndorsed=True while authority stays unestablished
        end_bundle = parse_strict_json((CASES_DIR / "extension-two-reader-r5e-endorsed" / "bundle.json").read_bytes())
        self.assertEqual(len(end_bundle["seals"]), 1)
        self.assertEqual(len(end_bundle["proofs"]), 1)
        self.assertGreaterEqual(len(end_bundle["proofs"][0]["siblings"]), 1)
        end_meta = parse_strict_json((CASES_DIR / "extension-two-reader-r5e-endorsed" / "case.json").read_bytes())
        reader_b_end_meta = dict(end_meta)
        reader_b_end_meta["trustedPublishers"] = [p for p in end_meta["trustedPublishers"] if not p.endswith("=acme.example.com")]
        rep_b_end = gen.verify_cnsa2_bundle(end_bundle, reader_b_end_meta, base_idx, base_defs)
        self.assertEqual(rep_b_end["summary"]["failed"], 0)
        self.assertGreater(rep_b_end["summary"]["incomplete"], 0)
        self.assertTrue(
            any(
                f["check"] == "authority" and f["result"] == "incomplete" and f["code"] == "unauthenticated_definition"
                for f in rep_b_end["findings"]
            )
        )
        self.assertEqual(len(rep_b_end["definitions"]), 1)
        self.assertTrue(rep_b_end["definitions"][0]["r5eEndorsed"])
        self.assertIsNotNone(rep_b_end["definitions"][0]["r5eEndorsementRef"])

    def test_30_upstream_nist_acvp_mldsa87_sigver_vectors(self) -> None:
        acvp_path = VECTORS_DIR / "nist-acvp-ml-dsa-87-sigver.json"
        self.assertTrue(acvp_path.is_file(), "Missing vectors/nist-acvp-ml-dsa-87-sigver.json")
        acvp = parse_strict_json(acvp_path.read_bytes())

        prov = acvp["provenance"]
        self.assertEqual(prov["source"], "https://github.com/usnistgov/ACVP-Server")
        self.assertEqual(prov["release"], "RELEASE/v1.1.0.44")
        self.assertEqual(prov["commit"], "c719d09ba78c58c8a2083f0967c23fafb2e088bc")
        self.assertEqual(
            prov["upstreamSha256"],
            "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
        )
        self.assertEqual(acvp["parameterSet"], "ML-DSA-87")

        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import generate_cnsa2_vectors as gen

        total = 0
        passed_count = 0
        failed_count = 0
        for tg in acvp["testGroups"]:
            self.assertEqual(tg["parameterSet"], "ML-DSA-87")
            ext_mu = bool(tg.get("externalMu", False))
            for tc in tg["tests"]:
                total += 1
                pk = bytes.fromhex(tc["pk"])
                sig = bytes.fromhex(tc["signature"])
                expected = bool(tc["testPassed"])
                if expected:
                    passed_count += 1
                else:
                    failed_count += 1
                if ext_mu:
                    mu = bytes.fromhex(tc["mu"])
                    got = gen.mldsa87_verify_external_mu(pk, mu, sig)
                else:
                    msg = bytes.fromhex(tc["message"])
                    ctx = bytes.fromhex(tc.get("context", ""))
                    got = gen.mldsa87_verify(pk, msg, sig, ctx)
                self.assertEqual(
                    got,
                    expected,
                    f"NIST ACVP tgId={tg['tgId']} tcId={tc['tcId']} mismatch: got={got} expected={expected}",
                )
        self.assertEqual(total, EXPECTED_ACVP_TESTS)
        self.assertEqual(passed_count, 6)
        self.assertEqual(failed_count, 24)

    def test_42_upstream_wycheproof_mldsa87_verify_vectors(self) -> None:
        wp_path = VECTORS_DIR / "wycheproof-ml-dsa-87-verify.json"
        self.assertTrue(wp_path.is_file(), "Missing vectors/wycheproof-ml-dsa-87-verify.json")
        wp = parse_strict_json(wp_path.read_bytes())

        prov = wp["provenance"]
        self.assertEqual(prov["source"], "https://github.com/C2SP/wycheproof")
        self.assertEqual(prov["license"], "Apache License 2.0")
        self.assertEqual(prov["commit"], "20b256949ea8f21a11375619b1825027ca0668bd")
        self.assertEqual(
            prov["upstreamSha256"],
            "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14",
        )
        self.assertEqual(prov["upstreamTestCount"], 241)
        self.assertEqual(prov["upstreamGroupCount"], 26)
        self.assertEqual(prov["selectedTestCount"], EXPECTED_WYCHEPROOF_TESTS)
        self.assertEqual(prov["selectedGroupCount"], len(wp["testGroups"]))
        criteria = prov["selectionCriteria"]
        self.assertEqual(len(criteria), len(wp["testGroups"]))
        for entry, tg in zip(criteria, wp["testGroups"], strict=True):
            self.assertEqual(entry["tcIds"], [tc["tcId"] for tc in tg["tests"]])
            self.assertEqual(entry["selected"], len(tg["tests"]))
        observed_flags = sorted({fl for tg in wp["testGroups"] for tc in tg["tests"] for fl in tc.get("flags", [])})
        self.assertEqual(prov["coveredFlags"], observed_flags)
        self.assertEqual(len(observed_flags), 13)
        self.assertEqual(wp["algorithm"], "ML-DSA-87")

        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import generate_cnsa2_vectors as gen

        total = 0
        valid_count = 0
        invalid_count = 0
        for tg in wp["testGroups"]:
            pk = bytes.fromhex(tg["publicKey"])
            for tc in tg["tests"]:
                total += 1
                msg = bytes.fromhex(tc["msg"])
                sig = bytes.fromhex(tc["sig"])
                ctx = bytes.fromhex(tc.get("ctx", ""))
                expected = tc["result"] == "valid"
                if expected:
                    valid_count += 1
                else:
                    invalid_count += 1
                got = gen.mldsa87_verify(pk, msg, sig, ctx)
                self.assertEqual(
                    got,
                    expected,
                    f"Wycheproof tcId={tc['tcId']} mismatch: got={got} expected={expected}",
                )
        self.assertEqual(total, EXPECTED_WYCHEPROOF_TESTS)
        self.assertEqual(valid_count, 14)
        self.assertEqual(invalid_count, 28)

    def test_historical_r5e_api_block0_artifacts_untouched(self) -> None:
        b0_bytes = (GENESIS_DIR / "block-0-r5e-api.json").read_bytes()
        pub_bytes = (GENESIS_DIR / "publications.json").read_bytes()
        rep_bytes = (GENESIS_DIR / "report-chain.canonical.json").read_bytes()

        self.assertEqual(hashlib.sha256(b0_bytes).hexdigest(), EXPECTED_BLOCK_0_SHA256)
        self.assertEqual(hashlib.sha256(pub_bytes).hexdigest(), EXPECTED_PUBLICATIONS_SHA256)
        self.assertEqual(hashlib.sha256(rep_bytes).hexdigest(), EXPECTED_CANONICAL_REPORT_SHA256)

        rep = parse_strict_json(rep_bytes)
        self.assertEqual(encode_canonical_json(rep), rep_bytes)
        self.assertEqual(rep["summary"], {"failed": 0, "incomplete": 0, "ok": 122})
        self.assertEqual(rep["start"]["chain"], EXPECTED_CHAIN_REF)
        self.assertEqual(rep["start"]["deployment"], "r5e-api")

        root_pem = (GENESIS_DIR / "r5e-root.pub.pem").read_text(encoding="ascii")
        root_b64 = "".join(ln.strip() for ln in root_pem.splitlines() if not ln.startswith("-----"))
        root_spki = base64.b64decode(root_b64, validate=True)
        self.assertEqual(compute_key_id_sha256("ed25519", root_spki[12:]), EXPECTED_ROOT_KEY_ID)

        pub_pem = (GENESIS_DIR / "r5e-publisher.pub.pem").read_text(encoding="ascii")
        pub_b64 = "".join(ln.strip() for ln in pub_pem.splitlines() if not ln.startswith("-----"))
        pub_spki = base64.b64decode(pub_b64, validate=True)
        self.assertEqual(compute_key_id_sha256("es256", pub_spki[26:]), EXPECTED_PUBLISHER_KEY_ID)


if __name__ == "__main__":
    unittest.main(verbosity=2)
