#!/usr/bin/env python3
"""Deterministic generator for the Amendment A12 (r5e.suite/cnsa2-v1) conformance corpus.

Produces cryptographically real, bit-for-bit reproducible conformance cases under cases/
using:
- NIST FIPS 204 ML-DSA-87 (deterministic signing rnd = 0^32, external-mu, and locally generated FIPS 204 structural/boundary negative mutations)
- NIST P-384 ECDSA (ES384, deterministic RFC 6979 low-S and high-S negative)
- NIST P-256 ECDSA (ES256) and RFC 8032 Ed25519 (dropped-algorithm negative cases only)
- SHA-384 content/evidence/key references and RFC 9162 SHA-384 Merkle trees

Zero external Python dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITIONS_DIR = REPO_ROOT / "definitions"
CASES_DIR = REPO_ROOT / "cases"

DSSE_PAYLOAD_TYPE_V2 = "application/vnd.r5e.provenance-evidence+json;v=2"
SUITE_CNSA2_V1 = "r5e.suite/cnsa2-v1"

START_STREAM_KINDS = {
    "provenance.r5e.io/v2/ChainStarted",
    "provenance.r5e.io/v2/Deployment",
    "provenance.r5e.io/v2/RootsChanged",
}
AUTHORITY_EXEMPT_KINDS = {
    "provenance.r5e.io/v2/Principal",
    "provenance.r5e.io/v2/Succession",
    "provenance.r5e.io/v2/DefinitionPublished",
    "provenance.r5e.io/v2/ChainStarted",
    "provenance.r5e.io/v2/Deployment",
    "provenance.r5e.io/v2/RootsChanged",
    "provenance.r5e.io/v2/RootChangeApproval",
}

# ===========================================================================
# 1. Canonical JSON (RFC 8785 / Core C1) & References
# ===========================================================================

def _utf16_key(k: str) -> bytes:
    return k.encode("utf-16-be")


def encode_canonical_json(value: Any) -> bytes:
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
        return b"[" + b",".join(encode_canonical_json(v) for v in value) + b"]"
    if isinstance(value, dict):
        parts = []
        for k in sorted(value.keys(), key=_utf16_key):
            kb = json.dumps(k, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            parts.append(kb + b":" + encode_canonical_json(value[k]))
        return b"{" + b",".join(parts) + b"}"
    raise TypeError(f"Unsupported canonical JSON type: {type(value)}")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("ascii")
    return f"DSSEv1 {len(pt)} ".encode("ascii") + pt + f" {len(payload)} ".encode("ascii") + payload


def bytes_ref_sha384(raw: bytes) -> str:
    return "bytes:sha384:" + hashlib.sha384(raw).hexdigest()


def evidence_ref_sha384(raw: bytes) -> str:
    return "evidence:sha384:" + hashlib.sha384(raw).hexdigest()


def keyid_sha384(alg: str, raw_pk: bytes) -> str:
    alg_b = alg.encode("ascii")
    assert len(alg_b) < 128
    digest = hashlib.sha384(bytes([len(alg_b)]) + alg_b + raw_pk).hexdigest()
    return f"key:{alg}:sha384:{digest}"


def keyid_sha256(alg: str, raw_pk: bytes) -> str:
    alg_b = alg.encode("ascii")
    assert len(alg_b) < 128
    digest = hashlib.sha256(bytes([len(alg_b)]) + alg_b + raw_pk).hexdigest()
    return f"key:{alg}:sha256:{digest}"


# ===========================================================================
# 2. RFC 9162 Merkle Tree (SHA-384)
# ===========================================================================

def _leaf_hash_sha384(digest_bytes: bytes) -> bytes:
    return hashlib.sha384(b"\x00" + digest_bytes).digest()


def _node_hash_sha384(left: bytes, right: bytes) -> bytes:
    return hashlib.sha384(b"\x01" + left + right).digest()


def _largest_pow2_lt(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def merkle_root_bytes_sha384(digests: list[bytes]) -> bytes:
    n = len(digests)
    assert n >= 1
    if n == 1:
        return _leaf_hash_sha384(digests[0])
    k = _largest_pow2_lt(n)
    return _node_hash_sha384(merkle_root_bytes_sha384(digests[:k]), merkle_root_bytes_sha384(digests[k:]))


def merkle_proof_sha384(digests: list[bytes], index: int) -> list[str]:
    n = len(digests)
    assert 0 <= index < n
    if n == 1:
        return []
    k = _largest_pow2_lt(n)
    if index < k:
        sub = merkle_proof_sha384(digests[:k], index)
        sib = merkle_root_bytes_sha384(digests[k:])
    else:
        sub = merkle_proof_sha384(digests[k:], index - k)
        sib = merkle_root_bytes_sha384(digests[:k])
    return sub + ["sha384:" + sib.hex()]


def verify_merkle_proof_sha384(
    leaf_digest: bytes, index: int, tree_size: int, siblings: list[str], expected_root: str
) -> bool:
    if not (0 <= index < tree_size):
        return False
    if not re.fullmatch(r"sha384:[0-9a-f]{96}", expected_root):
        return False
    sib_bytes = []
    for s in siblings:
        if not re.fullmatch(r"sha384:[0-9a-f]{96}", s):
            return False
        sib_bytes.append(bytes.fromhex(s.split(":", 1)[1]))
    fn = index
    sn = tree_size - 1
    r = _leaf_hash_sha384(leaf_digest)
    for p in sib_bytes:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _node_hash_sha384(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node_hash_sha384(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return False
    return ("sha384:" + r.hex()) == expected_root


# ===========================================================================
# 3. Pure-Python FIPS 204 ML-DSA-87
# ===========================================================================

Q = 8380417
D = 13
K = 8
L = 7
ETA = 2
TAU = 60
BETA = 120
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
OMEGA = 75
CTILDE_BYTES = 64


def _bitrev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(256)]
INV_256 = pow(256, Q - 2, Q)


def _ntt(a: list[int]) -> list[int]:
    w = [x % Q for x in a]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length >>= 1
    return w


def _inv_ntt(a: list[int]) -> list[int]:
    w = [x % Q for x in a]
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = (-ZETAS[m]) % Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (z * (t - w[j + length])) % Q
            start += 2 * length
        length <<= 1
    return [(x * INV_256) % Q for x in w]


def _mod_pm(r: int, m: int) -> int:
    r %= m
    if r > m // 2:
        r -= m
    return r


def _power2round(r: int) -> tuple[int, int]:
    r %= Q
    r0 = _mod_pm(r, 1 << D)
    return ((r - r0) >> D, r0)


def _decompose(r: int) -> tuple[int, int]:
    r %= Q
    r0 = _mod_pm(r, 2 * GAMMA2)
    if r - r0 == Q - 1:
        return (0, r0 - 1)
    return ((r - r0) // (2 * GAMMA2), r0)


def _high_bits(r: int) -> int:
    return _decompose(r)[0]


def _low_bits(r: int) -> int:
    return _decompose(r)[1]


def _make_hint(z: int, r: int) -> int:
    return 1 if _high_bits(r) != _high_bits((r + z) % Q) else 0


def _use_hint(h: int, r: int) -> int:
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = _decompose(r)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _rej_ntt_poly(seed: bytes) -> list[int]:
    stream = hashlib.shake_128(seed).digest(840)
    out: list[int] = []
    pos = 0
    while len(out) < 256:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) + 420)
        v = stream[pos] | (stream[pos + 1] << 8) | ((stream[pos + 2] & 0x7F) << 16)
        pos += 3
        if v < Q:
            out.append(v)
    return out


def _rej_bounded_poly(seed: bytes) -> list[int]:
    stream = hashlib.shake_256(seed).digest(256)
    out: list[int] = []
    pos = 0
    while len(out) < 256:
        if pos >= len(stream):
            stream = hashlib.shake_256(seed).digest(len(stream) + 128)
        byte = stream[pos]
        pos += 1
        z0 = byte & 0x0F
        z1 = byte >> 4
        if z0 < 15:
            out.append(2 - (z0 % 5))
        if z1 < 15 and len(out) < 256:
            out.append(2 - (z1 % 5))
    return out


def _expand_a(rho: bytes) -> list[list[list[int]]]:
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def _sample_in_ball(c_tilde: bytes) -> list[int]:
    stream = hashlib.shake_256(c_tilde).digest(256)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - TAU, 256):
        while True:
            if pos >= len(stream):
                stream = hashlib.shake_256(c_tilde).digest(len(stream) + 128)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return c


def _pack_bits(vals: list[int], width: int) -> bytes:
    acc = 0
    bits = 0
    out = bytearray()
    mask = (1 << width) - 1
    for v in vals:
        acc |= (v & mask) << bits
        bits += width
        while bits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    assert bits == 0
    return bytes(out)


def _unpack_bits(data: bytes, width: int, count: int) -> list[int]:
    out = []
    acc = 0
    bits = 0
    mask = (1 << width) - 1
    idx = 0
    for _ in range(count):
        while bits < width:
            acc |= data[idx] << bits
            idx += 1
            bits += 8
        out.append(acc & mask)
        acc >>= width
        bits -= width
    return out


def _bit_pack(poly: list[int], b: int, width: int) -> bytes:
    return _pack_bits([b - w for w in poly], width)


def _bit_unpack(data: bytes, b: int, width: int) -> list[int]:
    return [b - u for u in _unpack_bits(data, width, 256)]


def _expand_mask(rho_pp: bytes, mu_idx: int) -> list[list[int]]:
    return [
        _bit_unpack(hashlib.shake_256(rho_pp + (mu_idx + r).to_bytes(2, "little")).digest(640), GAMMA1, 20)
        for r in range(L)
    ]


def _w1_encode(w1: list[list[int]]) -> bytes:
    return b"".join(_pack_bits(p, 4) for p in w1)


def hint_bit_pack(h: list[list[int]]) -> bytes:
    y = bytearray(OMEGA + K)
    idx = 0
    for i in range(K):
        for j in range(256):
            if h[i][j] != 0:
                y[idx] = j
                idx += 1
        y[OMEGA + i] = idx
    return bytes(y)


def hint_bit_unpack(y: bytes) -> list[list[int]] | None:
    if len(y) != OMEGA + K:
        return None
    h = [[0] * 256 for _ in range(K)]
    idx = 0
    for i in range(K):
        limit = y[OMEGA + i]
        if limit < idx or limit > OMEGA:
            return None
        first = idx
        while idx < limit:
            if idx > first and y[idx - 1] >= y[idx]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    for i in range(idx, OMEGA):
        if y[i] != 0:
            return None
    return h


def sig_encode(c_tilde: bytes, z: list[list[int]], h: list[list[int]]) -> bytes:
    return c_tilde + b"".join(_bit_pack(p, GAMMA1, 20) for p in z) + hint_bit_pack(h)


def sig_decode(sig: bytes) -> tuple[bytes, list[list[int]], list[list[int]]] | None:
    if len(sig) != 4627:
        return None
    c_tilde = sig[:CTILDE_BYTES]
    z = [_bit_unpack(sig[CTILDE_BYTES + i * 640 : CTILDE_BYTES + (i + 1) * 640], GAMMA1, 20) for i in range(L)]
    h = hint_bit_unpack(sig[CTILDE_BYTES + L * 640 :])
    if h is None:
        return None
    return c_tilde, z, h


def _pk_encode(rho: bytes, t1: list[list[int]]) -> bytes:
    return rho + b"".join(_pack_bits(p, 10) for p in t1)


def _pk_decode(pk: bytes) -> tuple[bytes, list[list[int]]]:
    rho = pk[:32]
    t1 = [_unpack_bits(pk[32 + i * 320 : 32 + (i + 1) * 320], 10, 256) for i in range(K)]
    return rho, t1


def _sk_encode(
    rho: bytes, key_k: bytes, tr: bytes, s1: list[list[int]], s2: list[list[int]], t0: list[list[int]]
) -> bytes:
    out = bytearray(rho + key_k + tr)
    for p in s1:
        out.extend(_bit_pack(p, ETA, 3))
    for p in s2:
        out.extend(_bit_pack(p, ETA, 3))
    for p in t0:
        out.extend(_bit_pack(p, 1 << (D - 1), 13))
    return bytes(out)


def _sk_decode(sk: bytes):
    rho, key_k, tr = sk[0:32], sk[32:64], sk[64:128]
    off = 128
    s1 = []
    for _ in range(L):
        s1.append(_bit_unpack(sk[off : off + 96], ETA, 3))
        off += 96
    s2 = []
    for _ in range(K):
        s2.append(_bit_unpack(sk[off : off + 96], ETA, 3))
        off += 96
    t0 = []
    for _ in range(K):
        t0.append(_bit_unpack(sk[off : off + 416], 1 << (D - 1), 13))
        off += 416
    return rho, key_k, tr, s1, s2, t0


class MlDsa87Key:
    """Cached expanded ML-DSA-87 signing key for fast deterministic corpus generation."""

    def __init__(self, label: str):
        xi = hashlib.sha384(f"r5e-cnsa2-v1-mldsa87:{label}".encode("utf-8")).digest()[:32]
        seed_exp = hashlib.shake_256(xi + bytes([K, L])).digest(128)
        self.rho, rho_p, self.key_k = seed_exp[:32], seed_exp[32:96], seed_exp[96:128]
        self.a_hat = _expand_a(self.rho)
        s1 = [_rej_bounded_poly(rho_p + s.to_bytes(2, "little")) for s in range(L)]
        s2 = [_rej_bounded_poly(rho_p + (L + r).to_bytes(2, "little")) for r in range(K)]
        self.s1_hat = [_ntt(p) for p in s1]
        self.s2_hat = [_ntt(p) for p in s2]
        t = []
        for r in range(K):
            acc = [0] * 256
            for s in range(L):
                ar, sr = self.a_hat[r][s], self.s1_hat[s]
                for j in range(256):
                    acc[j] = (acc[j] + ar[j] * sr[j]) % Q
            tr_poly = _inv_ntt(acc)
            t.append([(tr_poly[j] + s2[r][j]) % Q for j in range(256)])
        t1 = [[0] * 256 for _ in range(K)]
        t0 = [[0] * 256 for _ in range(K)]
        for r in range(K):
            for j in range(256):
                t1[r][j], t0[r][j] = _power2round(t[r][j])
        self.t0_hat = [_ntt(p) for p in t0]
        self.pk = _pk_encode(self.rho, t1)
        self.tr = hashlib.shake_256(self.pk).digest(64)
        self.sk = _sk_encode(self.rho, self.key_k, self.tr, s1, s2, t0)
        self.algorithm = "ml-dsa-87"
        self.keyid = keyid_sha384("ml-dsa-87", self.pk)

    def sign_mu(self, mu: bytes, rnd: bytes = b"\x00" * 32) -> bytes:
        rho_pp = hashlib.shake_256(self.key_k + rnd + mu).digest(64)
        kappa = 0
        while True:
            y = _expand_mask(rho_pp, kappa)
            kappa += L
            y_hat = [_ntt(p) for p in y]
            w = []
            for r in range(K):
                acc = [0] * 256
                for s in range(L):
                    ar, yr = self.a_hat[r][s], y_hat[s]
                    for j in range(256):
                        acc[j] = (acc[j] + ar[j] * yr[j]) % Q
                w.append(_inv_ntt(acc))
            w1 = [[_high_bits(x) for x in p] for p in w]
            c_tilde = hashlib.shake_256(mu + _w1_encode(w1)).digest(CTILDE_BYTES)
            c = _sample_in_ball(c_tilde)
            c_hat = _ntt(c)
            z = []
            z_bad = False
            for s in range(L):
                cs1 = _inv_ntt([(c_hat[j] * self.s1_hat[s][j]) % Q for j in range(256)])
                z_s = [_mod_pm(y[s][j] + cs1[j], Q) for j in range(256)]
                if max(abs(x) for x in z_s) >= GAMMA1 - BETA:
                    z_bad = True
                    break
                z.append(z_s)
            if z_bad:
                continue
            cs2 = [_inv_ntt([(c_hat[j] * self.s2_hat[r][j]) % Q for j in range(256)]) for r in range(K)]
            w_minus_cs2 = []
            r0_bad = False
            for r in range(K):
                diff = [(w[r][j] - cs2[r][j]) % Q for j in range(256)]
                w_minus_cs2.append(diff)
                for j in range(256):
                    if abs(_low_bits(diff[j])) >= GAMMA2 - BETA:
                        r0_bad = True
                        break
                if r0_bad:
                    break
            if r0_bad:
                continue
            ct0 = [_inv_ntt([(c_hat[j] * self.t0_hat[r][j]) % Q for j in range(256)]) for r in range(K)]
            if any(max(abs(_mod_pm(x, Q)) for x in p) >= GAMMA2 for p in ct0):
                continue
            h = []
            weight = 0
            for r in range(K):
                hr = []
                for j in range(256):
                    bit = _make_hint((-ct0[r][j]) % Q, (w_minus_cs2[r][j] + ct0[r][j]) % Q)
                    hr.append(bit)
                    weight += bit
                h.append(hr)
            if weight > OMEGA:
                continue
            return sig_encode(c_tilde, z, h)

    def sign(self, msg: bytes, ctx: bytes = b"", rnd: bytes = b"\x00" * 32) -> bytes:
        mu = hashlib.shake_256(self.tr + b"\x00" + bytes([len(ctx)]) + ctx + msg).digest(64)
        return self.sign_mu(mu, rnd=rnd)

    def sign_external_mu(self, msg: bytes, rnd: bytes = bytes(range(32))) -> bytes:
        tr_ext = hashlib.shake_256(self.pk).digest(64)
        mu_ext = hashlib.shake_256(tr_ext + b"\x00\x00" + msg).digest(64)
        return self.sign_mu(mu_ext, rnd=rnd)

    def sign_mu_discriminating_z_bound(self, mu: bytes, rnd: bytes = b"\x00" * 32) -> bytes:
        """Generate a mathematically consistent ML-DSA-87 signature whose ONLY defect is ||z||_inf >= gamma1 - beta.

        All other FIPS 204 invariants hold (lossless 20-bit packable z in [-(gamma1-1), gamma1],
        ||r0||_inf < gamma2 - beta, ||ct0||_inf < gamma2, hint weight <= omega), so c_tilde_prime == c_tilde
        holds bit-for-bit and a lax verifier skipping the ||z||_inf < gamma1 - beta check would accept it.
        """
        rho_pp = hashlib.shake_256(self.key_k + rnd + mu).digest(64)
        kappa = 0
        while True:
            y = _expand_mask(rho_pp, kappa)
            kappa += L
            y_hat = [_ntt(p) for p in y]
            w = []
            for r in range(K):
                acc = [0] * 256
                for s in range(L):
                    ar, yr = self.a_hat[r][s], y_hat[s]
                    for j in range(256):
                        acc[j] = (acc[j] + ar[j] * yr[j]) % Q
                w.append(_inv_ntt(acc))
            w1 = [[_high_bits(x) for x in p] for p in w]
            c_tilde = hashlib.shake_256(mu + _w1_encode(w1)).digest(CTILDE_BYTES)
            c = _sample_in_ball(c_tilde)
            c_hat = _ntt(c)
            z = []
            packable = True
            max_abs_z = 0
            for s in range(L):
                cs1 = _inv_ntt([(c_hat[j] * self.s1_hat[s][j]) % Q for j in range(256)])
                z_s = [_mod_pm(y[s][j] + cs1[j], Q) for j in range(256)]
                for x in z_s:
                    if x > GAMMA1 or x < -(GAMMA1 - 1):
                        packable = False
                        break
                    ax = abs(x)
                    if ax > max_abs_z:
                        max_abs_z = ax
                if not packable:
                    break
                z.append(z_s)
            if not packable or max_abs_z < GAMMA1 - BETA:
                continue
            cs2 = [_inv_ntt([(c_hat[j] * self.s2_hat[r][j]) % Q for j in range(256)]) for r in range(K)]
            w_minus_cs2 = []
            r0_bad = False
            for r in range(K):
                diff = [(w[r][j] - cs2[r][j]) % Q for j in range(256)]
                w_minus_cs2.append(diff)
                for j in range(256):
                    if abs(_low_bits(diff[j])) >= GAMMA2 - BETA:
                        r0_bad = True
                        break
                if r0_bad:
                    break
            if r0_bad:
                continue
            ct0 = [_inv_ntt([(c_hat[j] * self.t0_hat[r][j]) % Q for j in range(256)]) for r in range(K)]
            if any(max(abs(_mod_pm(x, Q)) for x in p) >= GAMMA2 for p in ct0):
                continue
            h = []
            weight = 0
            for r in range(K):
                hr = []
                for j in range(256):
                    bit = _make_hint((-ct0[r][j]) % Q, (w_minus_cs2[r][j] + ct0[r][j]) % Q)
                    hr.append(bit)
                    weight += bit
                h.append(hr)
            if weight > OMEGA:
                continue
            return sig_encode(c_tilde, z, h)

    def sign_discriminating_z_bound(self, msg: bytes, ctx: bytes = b"", rnd: bytes = b"\x00" * 32) -> bytes:
        mu = hashlib.shake_256(self.tr + b"\x00" + bytes([len(ctx)]) + ctx + msg).digest(64)
        return self.sign_mu_discriminating_z_bound(mu, rnd=rnd)

    def key_obj(self) -> dict[str, str]:
        return {"algorithm": self.algorithm, "bytes": b64(self.pk), "keyid": self.keyid}

    def pub_obj(self) -> dict[str, str]:
        return {"algorithm": self.algorithm, "bytes": b64(self.pk)}


def mldsa87_verify_external_mu(pk: bytes, mu: bytes, sig: bytes) -> bool:
    if len(pk) != 2592 or len(mu) != 64 or len(sig) != 4627:
        return False
    decoded = sig_decode(sig)
    if decoded is None:
        return False
    c_tilde, z, h = decoded
    if any(max(abs(x) for x in p) >= GAMMA1 - BETA for p in z):
        return False
    rho, t1 = _pk_decode(pk)
    a_hat = _expand_a(rho)
    c_hat = _ntt(_sample_in_ball(c_tilde))
    z_hat = [_ntt(p) for p in z]
    w1_prime = []
    for r in range(K):
        acc = [0] * 256
        for s in range(L):
            ar, zs = a_hat[r][s], z_hat[s]
            for j in range(256):
                acc[j] = (acc[j] + ar[j] * zs[j]) % Q
        t1_scaled_hat = _ntt([(x << D) % Q for x in t1[r]])
        w_approx = _inv_ntt([(acc[j] - c_hat[j] * t1_scaled_hat[j]) % Q for j in range(256)])
        w1_prime.append([_use_hint(h[r][j], w_approx[j]) for j in range(256)])
    return c_tilde == hashlib.shake_256(mu + _w1_encode(w1_prime)).digest(CTILDE_BYTES)


def mldsa87_verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    if len(pk) != 2592 or len(sig) != 4627 or len(ctx) > 255:
        return False
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + b"\x00" + bytes([len(ctx)]) + ctx + msg).digest(64)
    return mldsa87_verify_external_mu(pk, mu, sig)


def mldsa87_verify_lax_no_z_bound(pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """Self-test helper ONLY: skips ||z||_inf < gamma1 - beta to prove discriminating z-bound vectors match c_tilde."""
    if len(pk) != 2592 or len(sig) != 4627 or len(ctx) > 255:
        return False
    decoded = sig_decode(sig)
    if decoded is None:
        return False
    c_tilde, z, h = decoded
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + b"\x00" + bytes([len(ctx)]) + ctx + msg).digest(64)
    rho, t1 = _pk_decode(pk)
    a_hat = _expand_a(rho)
    c_hat = _ntt(_sample_in_ball(c_tilde))
    z_hat = [_ntt(p) for p in z]
    w1_prime = []
    for r in range(K):
        acc = [0] * 256
        for s in range(L):
            ar, zs = a_hat[r][s], z_hat[s]
            for j in range(256):
                acc[j] = (acc[j] + ar[j] * zs[j]) % Q
        t1_scaled_hat = _ntt([(x << D) % Q for x in t1[r]])
        w_approx = _inv_ntt([(acc[j] - c_hat[j] * t1_scaled_hat[j]) % Q for j in range(256)])
        w1_prime.append([_use_hint(h[r][j], w_approx[j]) for j in range(256)])
    return c_tilde == hashlib.shake_256(mu + _w1_encode(w1_prime)).digest(CTILDE_BYTES)


# ===========================================================================
# 4. Deterministic RFC 6979 ECDSA (ES384 / ES256) & RFC 8032 Ed25519
# ===========================================================================

P384_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
P384_A = P384_P - 3
P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
P384_GX = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
P384_GY = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _ec_add(p1, p2, p, a):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = ((3 * x1 * x1 + a) * pow(2 * y1, p - 2, p)) % p
    else:
        lam = ((y2 - y1) * pow(x2 - x1, p - 2, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def _ec_mul(k, pt, p, a):
    res = None
    addend = pt
    while k:
        if k & 1:
            res = _ec_add(res, addend, p, a)
        addend = _ec_add(addend, addend, p, a)
        k >>= 1
    return res


def _rfc6979_k(priv_d: int, h1: bytes, n: int, qlen: int, hashmod) -> int:
    v = b"\x01" * qlen
    k = b"\x00" * qlen
    x_bytes = priv_d.to_bytes(qlen, "big")
    h1_bytes = (int.from_bytes(h1, "big") % n).to_bytes(qlen, "big")
    k = hmac.new(k, v + b"\x00" + x_bytes + h1_bytes, hashmod).digest()
    v = hmac.new(k, v, hashmod).digest()
    k = hmac.new(k, v + b"\x01" + x_bytes + h1_bytes, hashmod).digest()
    v = hmac.new(k, v, hashmod).digest()
    while True:
        v = hmac.new(k, v, hashmod).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < n:
            return cand
        k = hmac.new(k, v + b"\x00", hashmod).digest()
        v = hmac.new(k, v, hashmod).digest()


class Es384Key:
    def __init__(self, label: str):
        seed = hashlib.sha384(f"r5e-cnsa2-v1-es384:{label}".encode("utf-8")).digest()
        self.d = (int.from_bytes(seed, "big") % (P384_N - 1)) + 1
        x, y = _ec_mul(self.d, (P384_GX, P384_GY), P384_P, P384_A)
        self.pk = b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")
        self.algorithm = "es384"
        self.keyid = keyid_sha384("es384", self.pk)

    def sign(self, msg: bytes, high_s: bool = False) -> bytes:
        h1 = hashlib.sha384(msg).digest()
        z = int.from_bytes(h1, "big")
        k = _rfc6979_k(self.d, h1, P384_N, 48, hashlib.sha384)
        rx, _ = _ec_mul(k, (P384_GX, P384_GY), P384_P, P384_A)
        r = rx % P384_N
        s = (pow(k, P384_N - 2, P384_N) * (z + r * self.d)) % P384_N
        half = P384_N // 2
        if not high_s and s > half:
            s = P384_N - s
        elif high_s and s <= half:
            s = P384_N - s
        return r.to_bytes(48, "big") + s.to_bytes(48, "big")

    def key_obj(self) -> dict[str, str]:
        return {"algorithm": self.algorithm, "bytes": b64(self.pk), "keyid": self.keyid}

    def pub_obj(self) -> dict[str, str]:
        return {"algorithm": self.algorithm, "bytes": b64(self.pk)}


def es384_pk_admissible(pk: bytes) -> bool:
    if len(pk) != 97 or pk[0] != 0x04:
        return False
    x = int.from_bytes(pk[1:49], "big")
    y = int.from_bytes(pk[49:97], "big")
    if x >= P384_P or y >= P384_P:
        return False
    return (y * y - (x * x * x + P384_A * x + P384_B)) % P384_P == 0


def es384_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if not es384_pk_admissible(pk) or len(sig) != 96:
        return False
    r = int.from_bytes(sig[:48], "big")
    s = int.from_bytes(sig[48:], "big")
    if not (1 <= r < P384_N and 1 <= s <= P384_N // 2):
        return False
    z = int.from_bytes(hashlib.sha384(msg).digest(), "big")
    w = pow(s, P384_N - 2, P384_N)
    u1 = (z * w) % P384_N
    u2 = (r * w) % P384_N
    px = int.from_bytes(pk[1:49], "big")
    py = int.from_bytes(pk[49:97], "big")
    pt = _ec_add(_ec_mul(u1, (P384_GX, P384_GY), P384_P, P384_A), _ec_mul(u2, (px, py), P384_P, P384_A), P384_P, P384_A)
    return pt is not None and (pt[0] % P384_N) == r


class Es256Key:
    """For dropped-algorithm negative vectors only."""

    def __init__(self, label: str, use_sha256_kid: bool = False):
        seed = hashlib.sha256(f"r5e-cnsa2-v1-es256:{label}".encode("utf-8")).digest()
        self.d = (int.from_bytes(seed, "big") % (P256_N - 1)) + 1
        x, y = _ec_mul(self.d, (P256_GX, P256_GY), P256_P, P256_A)
        self.pk = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        self.algorithm = "es256"
        self.keyid = keyid_sha256("es256", self.pk) if use_sha256_kid else keyid_sha384("es256", self.pk)

    def sign(self, msg: bytes) -> bytes:
        h1 = hashlib.sha256(msg).digest()
        z = int.from_bytes(h1, "big")
        k = _rfc6979_k(self.d, h1, P256_N, 32, hashlib.sha256)
        rx, _ = _ec_mul(k, (P256_GX, P256_GY), P256_P, P256_A)
        r = rx % P256_N
        s = (pow(k, P256_N - 2, P256_N) * (z + r * self.d)) % P256_N
        if s > P256_N // 2:
            s = P256_N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def key_obj(self) -> dict[str, str]:
        return {"algorithm": self.algorithm, "bytes": b64(self.pk), "keyid": self.keyid}


# Pure-Python RFC 8032 Ed25519 (for dropped-algorithm negative vectors only)
ED_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_BY = (4 * pow(5, ED_P - 2, ED_P)) % ED_P


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(ED_D * y * y + 1, ED_P - 2, ED_P) % ED_P
    x = pow(xx, (ED_P + 3) // 8, ED_P)
    if (x * x - xx) % ED_P != 0:
        x = (x * pow(2, (ED_P - 1) // 4, ED_P)) % ED_P
    if x % 2 != 0:
        x = ED_P - x
    return x


ED_B = (_ed_xrecover(ED_BY), ED_BY)


def _ed_add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    dx = (ED_D * x1 * x2 * y1 * y2) % ED_P
    x3 = ((x1 * y2 + x2 * y1) * pow(1 + dx, ED_P - 2, ED_P)) % ED_P
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - dx, ED_P - 2, ED_P)) % ED_P
    return (x3, y3)


def _ed_mul(pt, e):
    res = (0, 1)
    add = pt
    while e:
        if e & 1:
            res = _ed_add(res, add)
        add = _ed_add(add, add)
        e >>= 1
    return res


def _ed_enc(pt) -> bytes:
    x, y = pt
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


class Ed25519Key:
    """For dropped-algorithm negative vectors only."""

    def __init__(self, label: str, use_sha256_kid: bool = False):
        self.seed = hashlib.sha256(f"r5e-cnsa2-v1-ed25519:{label}".encode("utf-8")).digest()
        h = hashlib.sha512(self.seed).digest()
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        self.a = a
        self.prefix = h[32:]
        self.pk = _ed_enc(_ed_mul(ED_B, self.a))
        self.algorithm = "ed25519"
        self.keyid = keyid_sha256("ed25519", self.pk) if use_sha256_kid else keyid_sha384("ed25519", self.pk)

    def sign(self, msg: bytes) -> bytes:
        r = int.from_bytes(hashlib.sha512(self.prefix + msg).digest(), "little") % ED_L
        r_enc = _ed_enc(_ed_mul(ED_B, r))
        k = int.from_bytes(hashlib.sha512(r_enc + self.pk + msg).digest(), "little") % ED_L
        s = (r + k * self.a) % ED_L
        return r_enc + s.to_bytes(32, "little")

    def key_obj(self) -> dict[str, str]:
        return {"algorithm": self.algorithm, "bytes": b64(self.pk), "keyid": self.keyid}


# ===========================================================================
# 5. Normative A12 (r5e.suite/cnsa2-v1) Reference Verifier
#    Generates exact expected-report.json matching VERIFY-V2 + A5 + A6 + A9 + A12
# ===========================================================================

RE_BYTES_384 = re.compile(r"^bytes:sha384:[0-9a-f]{96}$")
RE_EVIDENCE_384 = re.compile(r"^evidence:sha384:[0-9a-f]{96}$")
RE_EVENT_384 = re.compile(r"^event:sha384:[0-9a-f]{96}$")
RE_EXACT_384 = re.compile(r"^(evidence|bytes|event):sha384:[0-9a-f]{96}$")
RE_KEYID_384 = re.compile(r"^key:([a-z0-9-]+):sha384:[0-9a-f]{96}$")
RE_KEYID_ANY = re.compile(r"^key:([a-z0-9-]+):([a-z0-9-]+):([0-9a-f]+)$")
RE_DIGEST_384 = re.compile(r"^sha384:[0-9a-f]{96}$")
RE_DEF_REF_384 = re.compile(r"^bytes:sha384:[0-9a-f]{96}#[a-z0-9.-]+/v[0-9a-z]+/[A-Za-z0-9]+$")
RE_TS = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$")
RE_START_STREAM = re.compile(r"^urn:r5e:stream:[a-z0-9][a-z0-9-]*:start$")
RE_START_CAND = re.compile(r"^urn:r5e:stream:[^:]+:start$")
RE_TYPED_REF_ANY = re.compile(r"^(?:bytes|evidence|event):([a-z0-9-]+):([0-9a-f]+)(?:#.*)?$")
RE_CROSS_CHAIN_ANY = re.compile(
    r"^chain:evidence:([a-z0-9-]+):([0-9a-f]+)/(?:bytes|evidence|event):([a-z0-9-]+):([0-9a-f]+)$"
)
RE_KEYID_BODY_ANY = re.compile(r"^key:([a-z0-9._-]+):([a-z0-9-]+):([0-9a-f]+)$")
RE_DIGEST_ANY = re.compile(
    r"^(sha1|md5|sha256|sha384|sha512|sha3-256|sha3-384|sha3-512|blake2b|blake2s|blake3):([0-9a-f]{16,})$"
)
CHECKPOINT_CROSS_SUITE_EXEMPT_FIELDS = frozenset({"chain", "root", "seal"})
CORE_INTERPRETED_KINDS = frozenset(
    {
        "provenance.r5e.io/v2/ChainStarted",
        "provenance.r5e.io/v2/Deployment",
        "provenance.r5e.io/v2/RootsChanged",
        "provenance.r5e.io/v2/RootChangeApproval",
        "provenance.r5e.io/v2/Endorsement",
        "provenance.r5e.io/v2/Revocation",
        "provenance.r5e.io/v2/Succession",
        "provenance.r5e.io/v2/Badge",
        "provenance.r5e.io/v2/EpochSeal",
        "provenance.r5e.io/v2/Checkpoint",
        "provenance.r5e.io/v2/DefinitionPublished",
    }
)


def _derive_keyid_from_pub_obj(pub_obj: Any) -> str | None:
    if not isinstance(pub_obj, dict):
        return None
    alg = pub_obj.get("algorithm")
    b_str = pub_obj.get("bytes")
    if alg not in ("ml-dsa-87", "es384") or type(b_str) is not str:
        return None
    try:
        raw_pk = base64.b64decode(b_str, validate=True)
        if b64(raw_pk) != b_str:
            return None
    except Exception:
        return None
    return keyid_sha384(alg, raw_pk)


def _check_core_signer_bindings(kp: str, payload: dict[str, Any], signers: list[str]) -> str | None:
    """Enforce code-level signer count, position, and embedded-key bindings for all 11 core kinds."""
    if kp not in CORE_INTERPRETED_KINDS:
        return None
    body = payload.get("body")
    if not isinstance(body, dict) or not signers or signers[0] != payload.get("issuer"):
        return "body_does_not_match_definition"
    if kp == "provenance.r5e.io/v2/ChainStarted":
        if len(signers) != 1:
            return "signature_count_differs_from_definition"
        if signers[0] != body.get("bootstrap") or _derive_keyid_from_pub_obj(body.get("bootstrapKey")) != body.get("bootstrap"):
            return "body_does_not_match_definition"
    elif kp == "provenance.r5e.io/v2/Deployment":
        if len(signers) != 2:
            return "signature_count_differs_from_definition"
        if signers[0] != body.get("bootstrap") or signers[1] != body.get("claimedBy"):
            return "body_does_not_match_definition"
    elif kp == "provenance.r5e.io/v2/RootsChanged":
        if len(signers) != 1:
            return "signature_count_differs_from_definition"
        if signers[0] != body.get("signer") or _derive_keyid_from_pub_obj(body.get("signerKey")) != body.get("signer"):
            return "body_does_not_match_definition"
    elif kp == "provenance.r5e.io/v2/RootChangeApproval":
        if len(signers) != 2:
            return "signature_count_differs_from_definition"
        if (
            signers[0] != body.get("root")
            or signers[1] != body.get("custodianKey")
            or _derive_keyid_from_pub_obj(body.get("custodianPublicKey")) != body.get("custodianKey")
        ):
            return "body_does_not_match_definition"
    elif kp == "provenance.r5e.io/v2/Endorsement":
        if "parent" in body:
            if len(signers) != 1:
                return "signature_count_differs_from_definition"
        else:
            if not (1 <= len(signers) <= 16):
                return "signature_count_differs_from_definition"
    elif kp == "provenance.r5e.io/v2/Revocation":
        if not (1 <= len(signers) <= 16):
            return "signature_count_differs_from_definition"
    elif kp == "provenance.r5e.io/v2/Succession":
        if len(signers) != 2:
            return "signature_count_differs_from_definition"
        if (
            signers[0] != body.get("predecessor")
            or signers[1] != body.get("successor")
            or _derive_keyid_from_pub_obj(body.get("successorKey")) != body.get("successor")
        ):
            return "body_does_not_match_definition"
    elif kp == "provenance.r5e.io/v2/Badge":
        if len(signers) != 2:
            return "signature_count_differs_from_definition"
        if signers[1] != body.get("subject") or _derive_keyid_from_pub_obj(body.get("subjectKey")) != body.get("subject"):
            return "body_does_not_match_definition"
    elif kp in (
        "provenance.r5e.io/v2/EpochSeal",
        "provenance.r5e.io/v2/Checkpoint",
        "provenance.r5e.io/v2/DefinitionPublished",
    ):
        if len(signers) != 1:
            return "signature_count_differs_from_definition"
    return None


def parse_instant(ts: str) -> datetime.datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    if "." in ts:
        head, tail = ts.split(".", 1)
        m = re.match(r"^([0-9]+)(.*)$", tail)
        assert m is not None
        frac = (m.group(1) + "000000")[:6]
        ts = f"{head}.{frac}{m.group(2)}"
    return datetime.datetime.fromisoformat(ts).astimezone(datetime.timezone.utc)


def keyid_alg(kid: str) -> str | None:
    m = RE_KEYID_ANY.fullmatch(kid)
    return m.group(1) if m else None


def load_base_definitions() -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    idx = json.loads((DEFINITIONS_DIR / "index.json").read_text(encoding="utf-8"))
    by_ref: dict[str, dict[str, Any]] = {}
    for kind_path, ref in idx.items():
        p = DEFINITIONS_DIR / (kind_path + ".json")
        raw = p.read_bytes()
        assert bytes_ref_sha384(raw) == ref
        by_ref[ref] = json.loads(raw)
    return idx, by_ref


def _is_es384_signer_allowed(kind_path: str, body: Any, pos_1based: int) -> bool:
    if not isinstance(body, dict):
        return False
    if kind_path == "provenance.r5e.io/v2/RootsChanged":
        return pos_1based == 1 and body.get("authorization") == "quorum"
    if kind_path == "provenance.r5e.io/v2/RootChangeApproval":
        return pos_1based == 1
    if kind_path == "provenance.r5e.io/v2/Endorsement":
        return "parent" not in body
    if kind_path == "provenance.r5e.io/v2/Revocation":
        return True
    return False


def _check_body_role_algorithms(kind_path: str, body: dict[str, Any]) -> tuple[bool, str | None]:
    """Returns (ok, error_code): checks non-root body key fields are ml-dsa-87 only."""
    must_be_pqc_kids: list[str] = []
    must_be_pqc_algs: list[str] = []

    if kind_path == "provenance.r5e.io/v2/ChainStarted":
        must_be_pqc_kids.extend([body["bootstrap"], body["publisher"]])
        must_be_pqc_algs.append(body["bootstrapKey"]["algorithm"])
    elif kind_path == "provenance.r5e.io/v2/Deployment":
        must_be_pqc_kids.extend([body["bootstrap"], body["claimedBy"]])
        for c in body.get("custodians", []):
            if "key" in c:
                must_be_pqc_kids.append(c["key"])
        must_be_pqc_kids.extend(body.get("recoveryKeys", []))
    elif kind_path == "provenance.r5e.io/v2/RootsChanged":
        for c in body.get("custodians", []):
            if "key" in c:
                must_be_pqc_kids.append(c["key"])
        must_be_pqc_kids.extend(body.get("recoveryKeys", []))
        if body.get("authorization") == "recovery":
            must_be_pqc_kids.append(body["signer"])
            must_be_pqc_algs.append(body["signerKey"]["algorithm"])
    elif kind_path == "provenance.r5e.io/v2/RootChangeApproval":
        must_be_pqc_kids.append(body["custodianKey"])
        must_be_pqc_algs.append(body["custodianPublicKey"]["algorithm"])
    elif kind_path == "provenance.r5e.io/v2/Endorsement":
        must_be_pqc_kids.append(body["subject"])
    elif kind_path == "provenance.r5e.io/v2/Badge":
        must_be_pqc_kids.append(body["subject"])
        must_be_pqc_algs.append(body["subjectKey"]["algorithm"])
    elif kind_path == "provenance.r5e.io/v2/Succession":
        must_be_pqc_kids.extend([body["predecessor"], body["successor"]])
        must_be_pqc_algs.append(body["successorKey"]["algorithm"])
    elif kind_path == "provenance.r5e.io/v2/Principal":
        must_be_pqc_kids.append(body["key"])
        must_be_pqc_algs.append(body["publicKey"]["algorithm"])
    elif kind_path == "provenance.r5e.io/v2/RetentionHoldRelease":
        must_be_pqc_kids.append(body["releasedBy"])

    for kid in must_be_pqc_kids:
        alg = keyid_alg(kid)
        if alg == "es384":
            return False, "algorithm_not_allowed_for_role"
        if alg != "ml-dsa-87":
            return False, "body_does_not_match_definition"
    for alg in must_be_pqc_algs:
        if alg == "es384":
            return False, "algorithm_not_allowed_for_role"
        if alg != "ml-dsa-87":
            return False, "body_does_not_match_definition"
    return True, None


def _validate_def_node(
    node: dict[str, Any],
    val: Any,
    signers: list[str],
    kind_path: str = "",
    depth: int = 0,
    allow_foreign_hash: bool = False,
) -> bool:
    t = node.get("type", "object")
    allowed_types = t if isinstance(t, list) else [t]
    matched_type = False
    for at in allowed_types:
        if at == "string" and type(val) is str:
            matched_type = True
        elif at == "ref" and type(val) is str:
            matched_type = True
        elif at == "integer" and type(val) is int and -(2**53 - 1) <= val <= (2**53 - 1):
            matched_type = True
        elif at == "boolean" and type(val) is bool:
            matched_type = True
        elif at == "object" and isinstance(val, dict):
            matched_type = True
        elif at == "array" and isinstance(val, list):
            matched_type = True
    if not matched_type:
        return False

    if "enum" in node and val not in node["enum"]:
        return False

    if type(val) is int:
        if "minimum" in node and val < node["minimum"]:
            return False
        if "maximum" in node and val > node["maximum"]:
            return False

    if type(val) is str:
        if "maxLength" in node and len(val.encode("utf-8")) > node["maxLength"]:
            return False
        if "pattern" in node:
            pat = node["pattern"]
            if re.fullmatch(pat, val) is None:
                return False
            if not allow_foreign_hash:
                if pat == "^evidence:[a-z0-9-]+:[0-9a-f]+$" and not RE_EVIDENCE_384.fullmatch(val):
                    return False
                elif pat == "^bytes:[a-z0-9-]+:[0-9a-f]+$" and not RE_BYTES_384.fullmatch(val):
                    return False
                elif pat == "^event:[a-z0-9-]+:[0-9a-f]+$" and not RE_EVENT_384.fullmatch(val):
                    return False
                elif pat == "^(evidence|bytes|event):[a-z0-9-]+:[0-9a-f]+$" and not RE_EXACT_384.fullmatch(val):
                    return False
                elif pat == "^key:[a-z0-9-]+:[a-z0-9-]+:[0-9a-f]+$":
                    m = RE_KEYID_384.fullmatch(val)
                    if not m or m.group(1) not in ("ml-dsa-87", "es384"):
                        return False
                elif pat == "^[a-z0-9-]+:[0-9a-f]+$" and not RE_DIGEST_384.fullmatch(val):
                    return False
                elif pat.startswith("^bytes:[a-z0-9-]+:[0-9a-f]+#") and not RE_DEF_REF_384.fullmatch(val):
                    return False
                else:
                    # Enforce active suite hash/key algorithms on arbitrary non-base definition patterns too.
                    mt = RE_TYPED_REF_ANY.fullmatch(val)
                    if mt is not None:
                        if "#" in val:
                            if not RE_DEF_REF_384.fullmatch(val):
                                return False
                        elif mt.group(1) != "sha384" or len(mt.group(2)) != 96:
                            return False
                    mcc = RE_CROSS_CHAIN_ANY.fullmatch(val)
                    if mcc is not None and (
                        mcc.group(1) != "sha384"
                        or len(mcc.group(2)) != 96
                        or mcc.group(3) != "sha384"
                        or len(mcc.group(4)) != 96
                    ):
                        return False
                    mk = RE_KEYID_BODY_ANY.fullmatch(val)
                    if mk is not None and (
                        mk.group(1) not in ("ml-dsa-87", "es384")
                        or mk.group(2) != "sha384"
                        or len(mk.group(3)) != 96
                    ):
                        return False
                    md = RE_DIGEST_ANY.fullmatch(val)
                    if md is not None and (md.group(1) != "sha384" or len(md.group(2)) != 96):
                        return False
        if "ref" in node:
            rspec = node["ref"]
            if rspec.get("bytes") and not RE_BYTES_384.fullmatch(val):
                return False
            if rspec.get("evidence"):
                if rspec.get("crossChain") and val.startswith("chain:"):
                    parts = val[6:].split("/", 1)
                    if len(parts) != 2 or not RE_EVIDENCE_384.fullmatch(parts[0]) or not RE_EVIDENCE_384.fullmatch(parts[1]):
                        return False
                elif not RE_EVIDENCE_384.fullmatch(val):
                    return False
        if "matchesSigner" in node:
            pos = node["matchesSigner"]
            if pos < 1 or pos > len(signers) or signers[pos - 1] != val:
                return False

    if isinstance(val, list):
        if node.get("unique"):
            seen = [encode_canonical_json(x) for x in val]
            if len(seen) != len(set(seen)):
                return False
        if "items" in node:
            for item in val:
                if not _validate_def_node(
                    node["items"], item, signers, kind_path=kind_path, depth=depth + 1, allow_foreign_hash=allow_foreign_hash
                ):
                    return False

    if isinstance(val, dict):
        props = node.get("properties", {})
        if node.get("additionalProperties") is False:
            if any(k not in props for k in val):
                return False
        for req in node.get("required", []):
            if req not in val:
                return False
        for ne in node.get("nonEmpty", []):
            if ne in val and val[ne] in ("", [], {}):
                return False
        if "maxEntries" in node and len(val) > node["maxEntries"]:
            return False
        if "keys" in node:
            for k in val:
                if re.fullmatch(node["keys"], k) is None:
                    return False
        for a, b in node.get("ordered", []):
            if a in val and b in val:
                va, vb = val[a], val[b]
                if type(va) is int and type(vb) is int:
                    if va > vb:
                        return False
                elif type(va) is str and type(vb) is str:
                    if parse_instant(va) > parse_instant(vb):
                        return False
        for k, v in val.items():
            sub_foreign = (
                (depth == 0 and kind_path == "provenance.r5e.io/v2/Checkpoint" and k == "crossSuiteCitations")
                or (allow_foreign_hash and depth == 2 and k in CHECKPOINT_CROSS_SUITE_EXEMPT_FIELDS)
            )
            if k in props:
                if not _validate_def_node(
                    props[k], v, signers, kind_path=kind_path, depth=depth + 1, allow_foreign_hash=sub_foreign
                ):
                    return False
            elif "values" in node:
                if not _validate_def_node(
                    node["values"], v, signers, kind_path=kind_path, depth=depth + 1, allow_foreign_hash=sub_foreign
                ):
                    return False
        if node.get("keyBytes") is True:
            alg = val.get("algorithm")
            b_str = val.get("bytes")
            if alg not in ("ml-dsa-87", "es384") or not isinstance(b_str, str):
                return False
            try:
                raw_pk = base64.b64decode(b_str, validate=True)
                if b64(raw_pk) != b_str:
                    return False
            except Exception:
                return False
            if alg == "ml-dsa-87" and len(raw_pk) != 2592:
                return False
            if alg == "es384" and not es384_pk_admissible(raw_pk):
                return False
        for k, pnode in props.items():
            if k in val and "derives" in pnode:
                target_field = pnode["derives"]["keyIdOf"]
                kb = val.get(target_field)
                if not isinstance(kb, dict):
                    return False
                alg = kb.get("algorithm")
                try:
                    raw_pk = base64.b64decode(kb.get("bytes", ""), validate=True)
                except Exception:
                    return False
                if alg not in ("ml-dsa-87", "es384") or keyid_sha384(alg, raw_pk) != val[k]:
                    return False
    return True


def _collect_bytes_refs(val: Any, out: set[str]) -> None:
    if type(val) is str:
        if RE_BYTES_384.fullmatch(val):
            out.add(val)
    elif isinstance(val, list):
        for item in val:
            _collect_bytes_refs(item, out)
    elif isinstance(val, dict):
        for v in val.values():
            _collect_bytes_refs(v, out)


def _export_top_level_suite_hash_ok(bundle: dict[str, Any]) -> bool:
    """Enforce r5e.suite/cnsa2-v1 SHA-384 hash tag & digest length across top-level export arrays (§3).

    Leaves records[].ref, records[].envelope.signatures[].keyid, and blobs[].ref for Layer 1/2
    identity/signature/content_hash checks, and leaves keys[].algorithm for Layer 1 signature checks.
    """
    for s in bundle.get("seals", []):
        if type(s) is not str or not RE_EVIDENCE_384.fullmatch(s):
            return False
    for cp in bundle.get("checkpoints", []):
        if type(cp) is not str or not RE_EVIDENCE_384.fullmatch(cp):
            return False
    for om in bundle.get("omissions", []):
        if not isinstance(om, dict) or type(om.get("ref")) is not str or not RE_EXACT_384.fullmatch(om["ref"]):
            return False
    for ke in bundle.get("keys", []):
        if not isinstance(ke, dict) or type(ke.get("keyid")) is not str or not RE_KEYID_384.fullmatch(ke["keyid"]):
            return False
    for pp in bundle.get("publicationProofs", []):
        if (
            not isinstance(pp, dict)
            or type(pp.get("targetProfileRef")) is not str
            or not RE_BYTES_384.fullmatch(pp["targetProfileRef"])
            or type(pp.get("commitment")) is not str
            or not RE_EVIDENCE_384.fullmatch(pp["commitment"])
            or type(pp.get("proofRef")) is not str
            or not RE_BYTES_384.fullmatch(pp["proofRef"])
        ):
            return False
    for pr in bundle.get("proofs", []):
        if (
            not isinstance(pr, dict)
            or type(pr.get("record")) is not str
            or not RE_EVIDENCE_384.fullmatch(pr["record"])
            or type(pr.get("seal")) is not str
            or not RE_EVIDENCE_384.fullmatch(pr["seal"])
            or not isinstance(pr.get("siblings"), list)
            or any(type(sb) is not str or not RE_DIGEST_384.fullmatch(sb) for sb in pr["siblings"])
        ):
            return False
    scope = bundle.get("scope")
    if isinstance(scope, dict):
        for at in scope.get("at", []):
            if not isinstance(at, dict) or type(at.get("event")) is not str or not RE_EVIDENCE_384.fullmatch(at["event"]):
                return False
    return True


def _has_expected_start_record_shape(rec: dict[str, Any]) -> bool:
    """Match r5e-verify-py / r5e-verify-rs readable start-record body shape guard."""
    payload = rec["payload"]
    body = payload.get("body")
    if not isinstance(body, dict):
        return False
    kp = rec["kind_path"]
    if kp == "provenance.r5e.io/v2/ChainStarted":
        defs = body.get("definitions")
        return (
            type(body.get("deployment")) is str
            and type(body.get("bootstrap")) is str
            and isinstance(defs, list)
            and all(isinstance(d, dict) and type(d.get("kind")) is str for d in defs)
        )
    if kp in ("provenance.r5e.io/v2/Deployment", "provenance.r5e.io/v2/RootsChanged"):
        roots = body.get("roots")
        if not (
            type(body.get("threshold")) is int
            and isinstance(roots, list)
            and len(roots) >= 1
            and all(
                isinstance(r, dict)
                and type(r.get("key")) is str
                and ("holder" not in r or type(r["holder"]) is str)
                for r in roots
            )
        ):
            return False
        if kp == "provenance.r5e.io/v2/Deployment":
            if not (
                type(body.get("accepts")) is str
                and type(body.get("bootstrap")) is str
                and type(body.get("claimedBy")) is str
            ):
                return False
        else:
            if not (
                type(body.get("chain")) is str
                and type(body.get("replaces")) is str
                and body.get("authorization") in ("quorum", "recovery")
                and type(body.get("signer")) is str
            ):
                return False
        if "recoveryKeys" in body:
            rk = body["recoveryKeys"]
            if not isinstance(rk, list) or not all(type(x) is str for x in rk):
                return False
        if "custodians" in body:
            cust = body["custodians"]
            if not isinstance(cust, list) or not all(
                isinstance(c, dict)
                and type(c.get("identity")) is str
                and ("key" not in c or type(c["key"]) is str)
                for c in cust
            ):
                return False
        return True
    return False


def _has_expected_approval_shape(rec: dict[str, Any]) -> bool:
    payload = rec["payload"]
    body = payload.get("body")
    return (
        type(payload.get("stream")) is str
        and type(payload.get("seq")) is int
        and isinstance(body, dict)
        and type(body.get("change")) is str
        and type(body.get("root")) is str
        and type(body.get("custodian")) is str
        and type(body.get("custodianKey")) is str
    )


def verify_cnsa2_bundle(
    bundle: dict[str, Any],
    case_meta: dict[str, Any],
    base_idx: dict[str, str],
    base_defs: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Reference A12 (r5e.suite/cnsa2-v1) verifier producing exact canonical report."""
    findings: list[dict[str, Any]] = []

    def add(layer: int, subject: str, check: str, result: str, code: str, about: str | None = None) -> None:
        findings.append(
            {"about": about, "check": check, "code": code, "layer": layer, "result": result, "subject": subject}
        )

    if not _export_top_level_suite_hash_ok(bundle):
        return {
            "findings": [
                {
                    "about": None,
                    "check": "shape",
                    "code": "malformed_bundle",
                    "layer": 1,
                    "result": "failed",
                    "subject": "bundle",
                }
            ],
            "format": "r5e.provenance-verify-report/v2",
            "summary": {"failed": 1, "incomplete": 0, "ok": 0},
        }

    trusted_profiles = set(case_meta.get("trustedProfiles") or [])
    trusted_publishers_raw = list(case_meta.get("trustedPublishers") or [])
    r5e_endorsers = set(case_meta.get("r5eEndorsers") or [])
    trusted_roots = case_meta.get("trustedRoots")
    trusted_chain = case_meta.get("trustedChain")
    min_start_seq = case_meta.get("minStartSeq")
    if trusted_roots is not None:
        if trusted_chain is None:
            raise ValueError("Ruling 2: trustedRoots requires trustedChain under r5e.suite/cnsa2-v1")
        if len(trusted_roots) == 0:
            raise ValueError("Ruling 2: trustedRoots must be non-empty when provided under r5e.suite/cnsa2-v1")

    def is_core_or_provenance(kind_path: str) -> bool:
        return kind_path.startswith("core.r5e.io/") or kind_path.startswith("provenance.r5e.io/")

    def publisher_believed(pub_kid: str, kind_path: str) -> bool:
        group = kind_path.split("/", 1)[0]
        for entry in trusted_publishers_raw:
            if "=" in entry:
                pk, doms = entry.split("=", 1)
                if pk == pub_kid:
                    for dom in doms.split(","):
                        if group == dom or group.endswith("." + dom):
                            return True
            elif entry == pub_kid:
                return True
        return False

    # Blobs
    valid_blobs: dict[str, bytes] = {}
    for bl in bundle["blobs"]:
        bref = bl["ref"]
        try:
            raw = base64.b64decode(bl["base64"], validate=True)
            assert b64(raw) == bl["base64"]
        except Exception:
            add(2, bref, "content_hash", "failed", "invalid_base64", None)
            continue
        if bytes_ref_sha384(raw) != bref:
            add(2, bref, "content_hash", "failed", "bytes_do_not_match_reference", None)
            continue
        valid_blobs[bref] = raw

    # Keys
    avail_keys: dict[str, tuple[str, bytes]] = {}
    for ke in bundle["keys"]:
        kid = ke["keyid"]
        try:
            raw = base64.b64decode(ke["bytes"], validate=True)
            assert b64(raw) == ke["bytes"]
        except Exception:
            add(1, kid, "key", "failed", "conflicting_or_unreadable_key", None)
            continue
        if kid in avail_keys and avail_keys[kid][1] != raw:
            add(1, kid, "key", "failed", "conflicting_or_unreadable_key", None)
            continue
        avail_keys[kid] = (ke["algorithm"], raw)

    # Layer 1: open records, identity, signature, suite
    opened: dict[str, dict[str, Any]] = {}
    for entry in bundle["records"]:
        rref = entry["ref"]
        env = entry["envelope"]
        try:
            p_bytes = base64.b64decode(env["payload"], validate=True)
            assert len(p_bytes) > 0 and b64(p_bytes) == env["payload"]
            sig_bytes_list = []
            for s in env["signatures"]:
                sb = base64.b64decode(s["sig"], validate=True)
                assert len(sb) > 0 and b64(sb) == s["sig"]
                sig_bytes_list.append(sb)
        except Exception:
            add(1, rref, "identity", "failed", "invalid_base64", None)
            continue
        payload = json.loads(p_bytes.decode("utf-8"))
        if encode_canonical_json(payload) != p_bytes:
            add(1, rref, "identity", "failed", "payload_not_canonical", None)
            continue
        if not isinstance(payload, dict):
            add(1, rref, "identity", "failed", "payload_not_an_object", None)
            continue
        signers = [s["keyid"] for s in env["signatures"]]
        if signers[0] != payload.get("issuer"):
            add(1, rref, "identity", "failed", "issuer_is_not_signer", None)
            continue
        if len(set(signers)) != len(signers):
            add(1, rref, "identity", "failed", "duplicate_signer", None)
            continue
        computed = evidence_ref_sha384(p_bytes)
        if computed != rref:
            add(1, rref, "identity", "failed", "payload_hashes_to_another_reference", computed)
            continue

        add(1, rref, "identity", "ok", "ok", None)
        kind_path = f"{payload.get('apiVersion', '')}/{payload.get('kind', '')}"
        pae = dsse_pae(DSSE_PAYLOAD_TYPE_V2, p_bytes)

        sig_results: dict[str, str] = {}
        for pos, (skid, sbytes) in enumerate(zip(signers, sig_bytes_list), start=1):
            m = RE_KEYID_ANY.fullmatch(skid)
            alg_from_kid = m.group(1) if m else None
            hash_from_kid = m.group(2) if m else None
            hex_from_kid = m.group(3) if m else None

            if alg_from_kid not in ("ml-dsa-87", "es384"):
                add(1, rref, "signature", "failed", "unsupported_algorithm", skid)
                sig_results[skid] = "failed"
                continue
            if alg_from_kid == "es384" and not _is_es384_signer_allowed(kind_path, payload.get("body"), pos):
                add(1, rref, "signature", "failed", "algorithm_not_allowed_for_role", skid)
                sig_results[skid] = "failed"
                continue
            if hash_from_kid != "sha384" or hex_from_kid is None or len(hex_from_kid) != 96:
                add(1, rref, "signature", "failed", "key_mismatch", skid)
                sig_results[skid] = "failed"
                continue
            if skid not in avail_keys:
                add(1, rref, "signature", "incomplete", "missing_key", skid)
                sig_results[skid] = "incomplete"
                continue
            k_alg, k_bytes = avail_keys[skid]
            if k_alg not in ("ml-dsa-87", "es384"):
                add(1, rref, "signature", "failed", "unsupported_algorithm", skid)
                sig_results[skid] = "failed"
                continue
            admissible = (len(k_bytes) == 2592) if k_alg == "ml-dsa-87" else es384_pk_admissible(k_bytes)
            if not admissible or keyid_sha384(k_alg, k_bytes) != skid:
                add(1, rref, "signature", "failed", "key_mismatch", skid)
                sig_results[skid] = "failed"
                continue
            ok_sig = mldsa87_verify(k_bytes, pae, sbytes) if k_alg == "ml-dsa-87" else es384_verify(k_bytes, pae, sbytes)
            if not ok_sig:
                add(1, rref, "signature", "failed", "bad_signature", skid)
                sig_results[skid] = "failed"
                continue
            add(1, rref, "signature", "ok", "ok", skid)
            sig_results[skid] = "ok"

        suite_res = None
        if kind_path == "provenance.r5e.io/v2/ChainStarted":
            b_obj = payload.get("body")
            s_val = b_obj.get("suite") if isinstance(b_obj, dict) else None
            if not isinstance(s_val, str) or len(s_val) == 0:
                add(1, rref, "suite", "failed", "missing_suite_revision", None)
                suite_res = "failed"
            elif s_val != SUITE_CNSA2_V1:
                add(1, rref, "suite", "failed", "unsupported_suite_revision", s_val)
                suite_res = "failed"
            else:
                add(1, rref, "suite", "ok", "ok", SUITE_CNSA2_V1)
                suite_res = "ok"

        opened[rref] = {
            "ref": rref,
            "payload": payload,
            "kind_path": kind_path,
            "signers": signers,
            "sig_results": sig_results,
            "all_sigs_ok": all(v == "ok" for v in sig_results.values()),
            "any_sig_failed": any(v == "failed" for v in sig_results.values()),
            "any_sig_incomplete": any(v == "incomplete" for v in sig_results.values()),
            "suite_res": suite_res,
            "body_res": None,
            "core_def_mismatch": False,
            "pub_res": None,
            "def_authenticated": False,
            "start_res": None,
            "start_code": None,
            "epoch_res": None,
            "epoch_events": set(),
            "seal_chain_failed": False,
            "membership_seals": set(),
        }

    # Layer 2: body check (Core & Provenance pinned to frozen base digest; extensions from blobs[]; Core 11 signer bindings)
    for rref, rec in opened.items():
        p = rec["payload"]
        kp = rec["kind_path"]
        env_ok = (
            RE_BYTES_384.fullmatch(p.get("schemaRef", "")) is not None
            and RE_BYTES_384.fullmatch(p.get("profileRef", "")) is not None
            and RE_KEYID_384.fullmatch(p.get("issuer", "")) is not None
            and (
                (p.get("seq") == 1 and p.get("previous") is None)
                or (p.get("seq", 0) > 1 and RE_EVIDENCE_384.fullmatch(str(p.get("previous", ""))) is not None)
            )
        )
        if not env_ok:
            add(2, rref, "body", "failed", "envelope_does_not_match_schema", None)
            rec["body_res"] = "failed"
            continue
        sref = p["schemaRef"]
        # Core & Provenance (core.r5e.io/* & provenance.r5e.io/*) MUST match frozen base definition digest.
        if is_core_or_provenance(kp):
            expected_base_ref = base_idx.get(kp)
            if expected_base_ref is None or sref != expected_base_ref:
                add(2, rref, "body", "failed", "core_definition_mismatch", sref)
                rec["body_res"] = "failed"
                rec["core_def_mismatch"] = True
                continue
            doc = base_defs.get(sref)
        else:
            doc = base_defs.get(sref)
            if doc is None and sref in valid_blobs:
                try:
                    raw_doc = valid_blobs[sref]
                    cand = json.loads(raw_doc.decode("utf-8"))
                    if encode_canonical_json(cand) == raw_doc and cand.get("format") == "r5e.kind-definition/v1":
                        doc = cand
                except Exception:
                    doc = None
        if doc is None:
            add(2, rref, "body", "incomplete", "definition_not_available", sref)
            rec["body_res"] = "incomplete"
            continue
        if doc["kind"] != kp:
            add(2, rref, "body", "failed", "definition_is_for_another_kind", None)
            rec["body_res"] = "failed"
            continue
        expected_sigs = doc.get("signatures", 1)
        body = p["body"]
        is_quorum_kind = (kp == "provenance.r5e.io/v2/Endorsement" and "parent" not in body) or (
            kp == "provenance.r5e.io/v2/Revocation"
        )
        if is_quorum_kind:
            if not (1 <= len(rec["signers"]) <= 16):
                add(2, rref, "body", "failed", "signature_count_differs_from_definition", None)
                rec["body_res"] = "failed"
                continue
        elif len(rec["signers"]) != expected_sigs:
            add(2, rref, "body", "failed", "signature_count_differs_from_definition", None)
            rec["body_res"] = "failed"
            continue
        # Belt-and-suspenders code-level signer count & binding check for Core 11 kinds
        core_err_early = _check_core_signer_bindings(kp, p, rec["signers"])
        if core_err_early == "signature_count_differs_from_definition":
            add(2, rref, "body", "failed", "signature_count_differs_from_definition", None)
            rec["body_res"] = "failed"
            continue
        if not _validate_def_node(doc["schema"], body, rec["signers"], kind_path=kp, depth=0):
            add(2, rref, "body", "failed", "body_does_not_match_definition", None)
            rec["body_res"] = "failed"
            continue
        if core_err_early is not None:
            add(2, rref, "body", "failed", core_err_early, None)
            rec["body_res"] = "failed"
            continue
        role_ok, role_err = _check_body_role_algorithms(kp, body)
        if not role_ok:
            add(2, rref, "body", "failed", role_err or "algorithm_not_allowed_for_role", None)
            rec["body_res"] = "failed"
            continue
        add(2, rref, "body", "ok", "ok", kp)
        rec["body_res"] = "ok"

    # Collect verified publication statements from DefinitionPublished
    # Ignore any entry trying to redefine core.r5e.io/* or provenance.r5e.io/* away from frozen base_idx.
    pub_statements: list[tuple[str, str, str, str]] = []  # (pub_ref, issuer, kind, def_ref)
    for rref, rec in opened.items():
        if rec["kind_path"] == "provenance.r5e.io/v2/DefinitionPublished" and rec["all_sigs_ok"] and rec["body_res"] == "ok":
            for item in rec["payload"]["body"]["definitions"]:
                ik = item["kind"]
                idref = item["definition"]
                if is_core_or_provenance(ik) and idref != base_idx.get(ik):
                    continue
                pub_statements.append((rref, rec["payload"]["issuer"], ik, idref))

    def set_pub(rref_p: str, rec_p: dict[str, Any], res_p: str, code_p: str, about_p: str | None) -> None:
        add(2, rref_p, "publication", res_p, code_p, about_p)
        rec_p["pub_res"] = res_p
        kp_p = rec_p["kind_path"]
        sref_p = rec_p["payload"].get("schemaRef")
        if is_core_or_provenance(kp_p):
            rec_p["def_authenticated"] = (sref_p == base_idx.get(kp_p)) and not rec_p["core_def_mismatch"]
        else:
            rec_p["def_authenticated"] = res_p == "ok"

    for rref, rec in opened.items():
        p = rec["payload"]
        kp = rec["kind_path"]
        if kp == "provenance.r5e.io/v2/ChainStarted" and rec["body_res"] == "ok":
            b = p["body"]
            p_ref, p_pub = b["publication"], b["publisher"]
            d_list = b["definitions"]
            if p_ref not in opened:
                set_pub(rref, rec, "incomplete", "publication_not_carried", p_ref)
                continue
            prec = opened[p_ref]
            if (
                prec["kind_path"] != "provenance.r5e.io/v2/DefinitionPublished"
                or prec["body_res"] != "ok"
                or prec["payload"]["issuer"] != p_pub
                or prec["any_sig_failed"]
            ):
                set_pub(rref, rec, "failed", "cited_publication_mismatch", p_ref)
                continue
            if prec["any_sig_incomplete"]:
                set_pub(rref, rec, "incomplete", "publication_not_verified", p_ref)
                continue
            kinds_seen = [d["kind"] for d in d_list]
            cs_pairs = {(d["kind"], d["definition"]) for d in d_list}
            pub_pairs = {(d["kind"], d["definition"]) for d in prec["payload"]["body"]["definitions"]}
            if (
                len(kinds_seen) != len(set(kinds_seen))
                or cs_pairs != pub_pairs
                or ("provenance.r5e.io/v2/ChainStarted", p["schemaRef"]) not in cs_pairs
            ):
                set_pub(rref, rec, "failed", "definitions_differ_from_publication", p_ref)
                continue
            if not all(publisher_believed(p_pub, d["kind"]) for d in d_list):
                set_pub(rref, rec, "incomplete", "publisher_not_trusted", p_ref)
                continue
            set_pub(rref, rec, "ok", "ok", p_ref)
            continue

        if kp == "provenance.r5e.io/v2/DefinitionPublished":
            issuer = p["issuer"]
            defs_in_pub = p["body"].get("definitions", []) if isinstance(p.get("body"), dict) else []
            if issuer not in r5e_endorsers and (
                not defs_in_pub
                or not all(publisher_believed(issuer, d["kind"]) for d in defs_in_pub if isinstance(d, dict) and "kind" in d)
            ):
                set_pub(rref, rec, "incomplete", "publisher_not_trusted", rref)
                continue

        stmts = [s for s in pub_statements if s[2] == kp]
        trusted_stmts = sorted([s for s in stmts if publisher_believed(s[1], kp)], key=lambda x: x[0])
        untrusted_stmts = sorted([s for s in stmts if not publisher_believed(s[1], kp)], key=lambda x: x[0])
        matching_trusted = [s for s in trusted_stmts if s[3] == p["schemaRef"]]
        if matching_trusted:
            set_pub(rref, rec, "ok", "ok", matching_trusted[0][0])
        elif trusted_stmts:
            set_pub(rref, rec, "failed", "definition_differs_from_published", trusted_stmts[0][0])
        else:
            matching_untrusted = [s for s in untrusted_stmts if s[3] == p["schemaRef"]]
            if matching_untrusted:
                set_pub(rref, rec, "incomplete", "publisher_not_trusted", matching_untrusted[0][0])
            else:
                set_pub(rref, rec, "incomplete", "publication_not_carried", p["schemaRef"])

    # Layer 2: profile_bounds (+ profile authority when neither trustedRoots nor trustedChain)
    use_root_authority = (trusted_roots is not None) or (trusted_chain is not None)
    parsed_profiles: dict[str, dict[str, Any]] = {}
    for bref, raw in valid_blobs.items():
        try:
            obj = json.loads(raw.decode("utf-8"))
            if isinstance(obj, dict) and obj.get("format") == "r5e.capture-profile/v2" and encode_canonical_json(obj) == raw:
                parsed_profiles[bref] = obj
        except Exception:
            pass

    for rref, rec in opened.items():
        p = rec["payload"]
        pref = p["profileRef"]
        if pref not in valid_blobs:
            add(2, rref, "profile_bounds", "incomplete", "profile_not_available", pref)
            continue
        prof = parsed_profiles.get(pref)
        if prof is None:
            add(2, rref, "profile_bounds", "failed", "unreadable_profile", pref)
            continue
        if prof["schemas"].get(rec["kind_path"]) != p["schemaRef"]:
            add(2, rref, "profile_bounds", "failed", "kind_not_in_profile", pref)
        elif not any(
            p["stream"].startswith(b["streamPrefix"])
            and any(p["actor"].startswith(ap) for ap in b["actorPrefixes"])
            and p["issuer"] in b["issuerKeys"]
            for b in prof["authority"]["bindings"]
        ):
            add(2, rref, "profile_bounds", "failed", "issuer_not_bound", pref)
        elif rec["kind_path"] in prof.get("policyRequiredKinds", []) and not isinstance(p["body"].get("policy"), dict):
            add(2, rref, "profile_bounds", "failed", "policy_required", pref)
        else:
            add(2, rref, "profile_bounds", "ok", "ok", pref)
        if not use_root_authority:
            if rec["core_def_mismatch"]:
                add(2, rref, "authority", "failed", "core_definition_mismatch", p["schemaRef"])
            elif (
                rec["body_res"] == "ok"
                and rec["all_sigs_ok"]
                and not rec["def_authenticated"]
                and rec["kind_path"] != "provenance.r5e.io/v2/DefinitionPublished"
            ):
                add(
                    2,
                    rref,
                    "authority",
                    "failed" if rec["pub_res"] == "failed" else "incomplete",
                    "unauthenticated_definition",
                    p["schemaRef"],
                )
            elif pref in trusted_profiles:
                add(2, rref, "authority", "ok", "ok", pref)
            else:
                add(2, rref, "authority", "incomplete", "profile_not_trusted", pref)

    # Layer 2: content
    base_def_refs = set(base_idx.values())
    omissions_map = {o["ref"]: o["reason"] for o in bundle.get("omissions", [])}
    for rref, rec in opened.items():
        refs_in_body: set[str] = set()
        _collect_bytes_refs(rec["payload"].get("body"), refs_in_body)
        for bref in sorted(refs_in_body):
            if bref in valid_blobs or bref in base_def_refs:
                add(2, rref, "content", "ok", "ok", bref)
            elif bref in omissions_map:
                add(2, rref, "content", "incomplete", "omitted_" + omissions_map[bref].replace("-", "_"), bref)
            else:
                add(2, rref, "content", "incomplete", "not_carried", bref)

    # Layer 2: previous & fork
    by_stream_seq: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for rec in opened.values():
        key = (rec["payload"]["stream"], rec["payload"]["seq"])
        by_stream_seq.setdefault(key, []).append(rec)
    for (stream, seq), recs in sorted(by_stream_seq.items()):
        if len(recs) >= 2:
            add(2, stream, "fork", "failed", "two_records_at_one_position", f"seq:{seq}")
        elif len(recs) == 1 and seq > 1:
            prev_recs = by_stream_seq.get((stream, seq - 1), [])
            if len(prev_recs) == 1:
                rec = recs[0]
                prec = prev_recs[0]
                if rec["payload"]["previous"] == prec["ref"]:
                    add(2, rec["ref"], "previous", "ok", "ok", prec["ref"])
                else:
                    add(2, rec["ref"], "previous", "failed", "previous_is_not_the_prior_record", prec["ref"])

    # Layer 3: seals, seal_chain, membership, cross_suite_citation
    seal_refs: list[str] = []
    for s in bundle.get("seals", []):
        if s not in seal_refs:
            seal_refs.append(s)
    for pr in bundle.get("proofs", []):
        if pr["seal"] not in seal_refs:
            seal_refs.append(pr["seal"])

    checked_seals: list[dict[str, Any]] = []
    for sref in seal_refs:
        if sref not in opened:
            add(3, sref, "seal", "incomplete", "seal_record_not_carried", None)
            continue
        srec = opened[sref]
        if srec["kind_path"] != "provenance.r5e.io/v2/EpochSeal":
            add(3, sref, "seal", "failed", "not_an_epoch_seal", None)
            continue
        checked_seals.append(srec)
        sp = srec["payload"]
        sb = sp["body"]
        # Sealer
        prof = parsed_profiles.get(sp["profileRef"])
        if prof is None:
            add(3, sref, "sealer", "incomplete", "profile_not_available", sp["profileRef"])
        elif any(
            sb["stream"].startswith(b["streamPrefix"]) and sp["issuer"] in b["sealerKeys"]
            for b in prof["authority"]["bindings"]
        ):
            add(3, sref, "sealer", "ok", "ok", sp["issuer"])
        else:
            add(3, sref, "sealer", "failed", "unauthorized_seal", sp["issuer"])
        # Epoch
        mref = sb["manifestRef"]
        if mref not in valid_blobs:
            add(3, sref, "epoch", "incomplete", "manifest_not_carried", mref)
            srec["epoch_res"] = "incomplete"
        else:
            manifest = json.loads(valid_blobs[mref].decode("utf-8"))
            events = manifest["events"]
            if not all(ev in opened for ev in events):
                add(3, sref, "epoch", "incomplete", "not_every_covered_record_is_carried", None)
                srec["epoch_res"] = "incomplete"
            else:
                digests = [bytes.fromhex(ev.split(":", 2)[2]) for ev in events]
                root_hex = "sha384:" + merkle_root_bytes_sha384(digests).hex()
                if sb["lastSeq"] - sb["firstSeq"] + 1 != len(events):
                    add(3, sref, "epoch", "failed", "epoch_range_length", None)
                    srec["epoch_res"] = "failed"
                elif root_hex != sb["root"]:
                    add(3, sref, "epoch", "failed", "epoch_root", None)
                    srec["epoch_res"] = "failed"
                else:
                    add(3, sref, "epoch", "ok", "ok", f"seq:{sb['firstSeq']}-{sb['lastSeq']}")
                    srec["epoch_res"] = "ok"
                    srec["epoch_events"] = set(events)

    # Layer 3: seal_chain
    for srec in checked_seals:
        sb = srec["payload"]["body"]
        fs = sb["firstSeq"]
        ps = sb.get("previousSeal")
        if fs == 1 and ps is not None:
            add(3, srec["ref"], "seal_chain", "failed", "first_seal_names_a_predecessor", None)
            srec["seal_chain_failed"] = True
        elif fs > 1 and ps is None:
            add(3, srec["ref"], "seal_chain", "failed", "seal_predecessor_missing", None)
            srec["seal_chain_failed"] = True
        elif fs > 1 and ps in opened:
            prec = opened[ps]
            if prec["kind_path"] == "provenance.r5e.io/v2/EpochSeal" and prec["payload"]["body"]["stream"] == sb["stream"] and prec["payload"]["body"]["lastSeq"] == fs - 1:
                add(3, srec["ref"], "seal_chain", "ok", "ok", ps)
            else:
                add(3, srec["ref"], "seal_chain", "failed", "seal_predecessor_does_not_adjoin", ps)
                srec["seal_chain_failed"] = True

    # Layer 3: membership proofs
    for pr in bundle.get("proofs", []):
        rref, sref, idx, sibs = pr["record"], pr["seal"], pr["index"], pr["siblings"]
        if rref not in opened or sref not in opened:
            add(3, rref, "membership", "incomplete", "seal_or_record_not_carried", sref)
            continue
        rec, srec = opened[rref], opened[sref]
        sb = srec["payload"]["body"]
        if rec["payload"]["stream"] != sb["stream"] or rec["payload"]["seq"] != sb["firstSeq"] + idx:
            add(3, rref, "membership", "failed", "position_does_not_match_seal", sref)
            continue
        leaf_d = bytes.fromhex(rref.split(":", 2)[2])
        tsize = sb["lastSeq"] - sb["firstSeq"] + 1
        if not verify_merkle_proof_sha384(leaf_d, idx, tsize, sibs, sb["root"]):
            add(3, rref, "membership", "failed", "proof_does_not_reach_root", sref)
            continue
        add(3, rref, "membership", "ok", "ok", sref)
        rec["membership_seals"].add(sref)

    # Layer 3: cross_suite_citation (A12 §5)
    for rref, rec in opened.items():
        if rec["kind_path"] == "provenance.r5e.io/v2/Checkpoint" and rec["body_res"] == "ok":
            for cit in rec["payload"]["body"].get("crossSuiteCitations", []):
                add(3, rref, "cross_suite_citation", "incomplete", "cross_suite_membership_unchecked", f"chain:{cit['chain']}/{cit['root']}")

    # Layer 2: start (A6 Slice 1 & 2 + A12 PQ Quorum Invariant)
    cand_start_streams: set[str] = set()
    for rec in opened.values():
        if RE_START_CAND.fullmatch(rec["payload"]["stream"]) or rec["kind_path"] in START_STREAM_KINDS:
            cand_start_streams.add(rec["payload"]["stream"])

    start_stream_failed = False
    start_stream_incomplete = False
    start_records_by_seq: dict[int, dict[str, Any]] = {}
    approval_recs = [
        rec for rec in opened.values()
        if rec["kind_path"] == "provenance.r5e.io/v2/RootChangeApproval" and rec["payload"]["stream"] not in cand_start_streams
    ]
    evaluated_approvals: dict[str, tuple[str, str]] = {}

    def check_terms(body: dict[str, Any], is_deployment: bool) -> str | None:
        roots = body["roots"]
        rkeys = [r["key"] for r in roots]
        k = body["threshold"]
        if len(rkeys) != len(set(rkeys)) or k < 1 or k > 16 or k > len(rkeys):
            return "invalid_deployment_terms"
        if is_deployment and body["claimedBy"] not in rkeys:
            return "invalid_deployment_terms"
        rec_keys = body.get("recoveryKeys", [])
        if len(rec_keys) != len(set(rec_keys)) or (set(rec_keys) & set(rkeys)):
            return "invalid_deployment_terms"
        custs = body.get("custodians", [])
        c_ids = [c["identity"] for c in custs]
        c_keys = [c["key"] for c in custs if "key" in c]
        if len(c_ids) != len(set(c_ids)) or len(c_keys) != len(set(c_keys)):
            return "invalid_deployment_terms"
        if set(c_keys) & (set(rkeys) | set(rec_keys)):
            return "invalid_deployment_terms"
        if any(r.get("holder") == "agent" for r in roots):
            return "invalid_deployment_terms"
        n_es384 = sum(1 for r in roots if r["publicKey"]["algorithm"] == "es384")
        if n_es384 >= k:
            return "insufficient_pq_root_quorum"
        return None

    def eval_approval(arec: dict[str, Any], target_r: dict[str, Any] | None, prior_p: dict[str, Any] | None) -> tuple[str, str]:
        aref = arec["ref"]
        if aref in evaluated_approvals:
            return evaluated_approvals[aref]
        ap = arec["payload"]
        ab = ap["body"]
        if arec["body_res"] == "failed" or arec["any_sig_failed"]:
            res, code, about = "failed", "invalid_root_change_approval", None
        elif arec["body_res"] == "incomplete" or arec["any_sig_incomplete"]:
            res, code, about = "incomplete", "unverified_root_change_approval", None
        elif not _has_expected_approval_shape(arec):
            res, code, about = "failed", "invalid_root_change_approval", None
        elif not arec["def_authenticated"]:
            res, code, about = (
                ("failed", "invalid_root_change_approval", None)
                if arec["pub_res"] == "failed"
                else ("incomplete", "unverified_root_change_approval", None)
            )
        elif ap["seq"] != 1 or sum(1 for x in opened.values() if x["payload"]["stream"] == ap["stream"]) > 1:
            res, code, about = "failed", "approval_not_alone_on_stream", ap["stream"]
        elif ab["change"] not in opened:
            res, code, about = "incomplete", "approved_change_not_carried", ab["change"]
        elif (
            target_r is None
            or target_r["kind_path"] != "provenance.r5e.io/v2/RootsChanged"
            or target_r["body_res"] == "failed"
            or (
                target_r["body_res"] == "ok"
                and (
                    not _has_expected_start_record_shape(target_r)
                    or target_r["payload"]["body"].get("authorization") != "quorum"
                    or (not target_r["def_authenticated"] and target_r["pub_res"] == "failed")
                )
            )
        ):
            res, code, about = "failed", "approval_not_for_quorum_change", ab["change"]
        elif target_r["body_res"] == "incomplete" or not target_r["def_authenticated"]:
            res, code, about = "incomplete", "unverified_start_record", ab["change"]
        elif prior_p is None:
            res, code, about = "incomplete", "prior_start_not_carried", target_r["payload"]["body"]["replaces"]
        elif prior_p["ref"] != target_r["payload"]["body"]["replaces"] or prior_p["start_res"] == "failed":
            res, code, about = "failed", "approval_not_for_quorum_change", prior_p["ref"]
        elif prior_p["start_res"] == "incomplete" and prior_p["start_code"] not in ("chain_not_trusted", "new_roots_not_trusted"):
            res, code, about = "incomplete", "unverified_start_record", prior_p["ref"]
        else:
            t_body = prior_p["payload"]["body"]
            t_roots = [r["key"] for r in t_body["roots"]]
            t_rec = set(t_body.get("recoveryKeys", []))
            if ab["root"] not in t_roots:
                res, code, about = "failed", "approver_not_in_quorum", ab["root"]
            elif ab["custodianKey"] in t_roots or ab["custodianKey"] in t_rec:
                res, code, about = "failed", "approver_not_in_quorum", ab["custodianKey"]
            else:
                cust_map = {c["identity"]: c for c in t_body.get("custodians", [])}
                if ab["custodian"] not in cust_map:
                    res, code, about = "failed", "approver_not_in_quorum", ab["custodian"]
                else:
                    ce = cust_map[ab["custodian"]]
                    if "key" in ce and ce["key"] != ab["custodianKey"]:
                        res, code, about = "failed", "custodian_key_not_bound", ab["custodianKey"]
                    else:
                        res, code, about = "ok", "ok", ab["change"]
        add(2, aref, "start", res, code, about)
        evaluated_approvals[aref] = (res, code)
        return res, code

    single_start_stream = next(iter(cand_start_streams)) if len(cand_start_streams) == 1 else None
    spent_recovery_keys: set[str] = set()

    if len(cand_start_streams) == 1:
        s_recs = sorted(
            [r for r in opened.values() if r["payload"]["stream"] == single_start_stream],
            key=lambda x: (x["payload"]["seq"], x["ref"]),
        )
        for rec in s_recs:
            rref = rec["ref"]
            rp = rec["payload"]
            rb = rp["body"]
            seq = rp["seq"]
            kp = rec["kind_path"]

            if kp not in START_STREAM_KINDS:
                res, code, about = "failed", "not_a_start_record", kp
            elif (
                not RE_START_STREAM.fullmatch(rp["stream"])
                or (kp == "provenance.r5e.io/v2/ChainStarted" and seq != 1)
                or (kp == "provenance.r5e.io/v2/Deployment" and seq != 2)
                or (kp == "provenance.r5e.io/v2/RootsChanged" and seq < 3)
            ):
                res, code, about = "failed", "wrong_start_position", f"seq:{seq}"
            elif len(by_stream_seq[(rp["stream"], seq)]) > 1:
                res, code, about = "failed", "forked_start_stream", f"seq:{seq}"
            elif rec["body_res"] == "failed" or rec["any_sig_failed"] or rec["suite_res"] == "failed":
                res, code, about = "failed", "invalid_start_record", None
            elif rec["body_res"] == "incomplete" or rec["any_sig_incomplete"]:
                res, code, about = "incomplete", "unverified_start_record", None
            elif not _has_expected_start_record_shape(rec):
                res, code, about = "failed", "invalid_start_record", None
            elif not rec["def_authenticated"]:
                res, code, about = (
                    ("failed", "invalid_start_record", None)
                    if rec["pub_res"] == "failed"
                    else ("incomplete", "unverified_start_record", None)
                )
            elif kp == "provenance.r5e.io/v2/ChainStarted":
                if rp["stream"] != f"urn:r5e:stream:{rb['deployment']}:start":
                    res, code, about = "failed", "deployment_stream_mismatch", rp["stream"]
                elif len([d["kind"] for d in rb["definitions"]]) != len({d["kind"] for d in rb["definitions"]}):
                    res, code, about = "failed", "invalid_start_record", None
                elif (rp["stream"], 2) not in by_stream_seq:
                    res, code, about = "incomplete", "deployment_not_carried", None
                else:
                    res, code, about = "ok", "ok", rb["bootstrap"]
            elif kp == "provenance.r5e.io/v2/Deployment":
                terr = check_terms(rb, is_deployment=True)
                if terr is not None:
                    res, code, about = "failed", terr, None
                elif rp["previous"] != rb["accepts"]:
                    res, code, about = "failed", "accepts_is_not_chain_started", rb["accepts"]
                elif 1 not in start_records_by_seq:
                    res, code, about = "incomplete", "chain_started_not_carried", rb["accepts"]
                else:
                    c_rec = start_records_by_seq[1]
                    if c_rec["ref"] != rb["accepts"] or c_rec["start_res"] == "failed":
                        res, code, about = "failed", "accepts_is_not_chain_started", c_rec["ref"]
                    elif c_rec["body_res"] == "ok" and rb["bootstrap"] != c_rec["payload"]["body"]["bootstrap"]:
                        res, code, about = "failed", "bootstrap_signer_mismatch", c_rec["payload"]["body"]["bootstrap"]
                    elif c_rec["start_res"] == "incomplete":
                        res, code, about = "incomplete", "unverified_start_record", c_rec["ref"]
                    elif trusted_chain is not None and rref != trusted_chain:
                        res, code, about = "failed", "chain_mismatch", trusted_chain
                    elif not (trusted_chain == rref or (trusted_roots is not None and rb["claimedBy"] in trusted_roots)):
                        res, code, about = "incomplete", "chain_not_trusted", rref
                    else:
                        res, code, about = "ok", "ok", c_rec["ref"]
            else:
                # RootsChanged (seq >= 3)
                prior = start_records_by_seq.get(seq - 1)
                for ar in approval_recs:
                    if ar["payload"].get("body", {}).get("change") == rref:
                        eval_approval(ar, rec, prior)
                terr = check_terms(rb, is_deployment=False)
                if terr is not None:
                    res, code, about = "failed", terr, None
                elif rp["previous"] != rb["replaces"]:
                    res, code, about = "failed", "replaces_is_not_prior_start", rb["replaces"]
                elif prior is None:
                    res, code, about = "incomplete", "prior_start_not_carried", rb["replaces"]
                elif prior["ref"] != rb["replaces"] or prior["start_res"] == "failed":
                    res, code, about = "failed", "replaces_is_not_prior_start", prior["ref"]
                else:
                    d_ref = prior["ref"] if seq == 3 else prior["payload"]["body"]["chain"]
                    spent_at_n = set(spent_recovery_keys)
                    if rb["authorization"] == "recovery":
                        spent_at_n.add(rb["signer"])
                    if rb["chain"] != d_ref:
                        res, code, about = "failed", "start_chain_mismatch", d_ref
                    elif parse_instant(rp["capturedAt"]) < parse_instant(prior["payload"]["capturedAt"]):
                        res, code, about = "failed", "start_timestamp_regression", prior["ref"]
                    elif prior["start_res"] == "incomplete" and prior["start_code"] not in ("chain_not_trusted", "new_roots_not_trusted"):
                        res, code, about = "incomplete", "unverified_start_record", prior["ref"]
                    elif rb["authorization"] == "recovery" and rb["signer"] not in prior["payload"]["body"].get("recoveryKeys", []):
                        res, code, about = "failed", "unauthorized_recovery_signer", rb["signer"]
                    elif set(rb.get("recoveryKeys", [])) & spent_at_n:
                        bad = sorted(set(rb.get("recoveryKeys", [])) & spent_at_n)[0]
                        res, code, about = "failed", "spent_recovery_key_retained", bad
                    elif rb["authorization"] == "quorum" and rb["signer"] not in [r["key"] for r in prior["payload"]["body"]["roots"]]:
                        res, code, about = "failed", "proposer_not_a_root", rb["signer"]
                    elif rb["authorization"] == "quorum" and len(prior["payload"]["body"].get("custodians", [])) < prior["payload"]["body"]["threshold"]:
                        res, code, about = "failed", "quorum_not_configured", None
                    else:
                        ok_quorum = True
                        if rb["authorization"] == "quorum":
                            ok_apps = [
                                ar for ar in approval_recs
                                if ar["payload"]["body"]["change"] == rref and evaluated_approvals.get(ar["ref"], ("", ""))[0] == "ok"
                            ]
                            by_root: dict[str, set[tuple[str, str]]] = {}
                            for ar in ok_apps:
                                ab = ar["payload"]["body"]
                                by_root.setdefault(ab["root"], set()).add((ab["custodian"], ab["custodianKey"]))
                            valid_root_votes = {r: next(iter(pairs)) for r, pairs in by_root.items() if len(pairs) == 1}
                            q_count = 0
                            for r_k, (c_id, c_k) in valid_root_votes.items():
                                conflict = any(
                                    or_k != r_k and (oc == c_id or okk == c_k)
                                    for or_k, pairs in by_root.items()
                                    for (oc, okk) in pairs
                                )
                                if not conflict:
                                    q_count += 1
                            if q_count < prior["payload"]["body"]["threshold"]:
                                ok_quorum = False
                        if not ok_quorum:
                            res, code, about = "incomplete", "quorum_not_carried", f"need:{prior['payload']['body']['threshold']}"
                        elif trusted_chain is not None and rb["chain"] != trusted_chain:
                            res, code, about = "failed", "chain_mismatch", trusted_chain
                        elif trusted_chain is None and trusted_roots is not None:
                            missing_new = sorted(set(r["key"] for r in rb["roots"]) - set(trusted_roots))
                            if missing_new:
                                res, code, about = "incomplete", "new_roots_not_trusted", missing_new[0]
                            else:
                                res, code, about = "ok", "ok", prior["ref"]
                        elif trusted_chain is None and trusted_roots is None:
                            res, code, about = "incomplete", "chain_not_trusted", rb["chain"]
                        else:
                            res, code, about = "ok", "ok", prior["ref"]
                        spent_recovery_keys = spent_at_n

            add(2, rref, "start", res, code, about)
            rec["start_res"] = res
            rec["start_code"] = code
            if res == "failed":
                start_stream_failed = True
            elif res == "incomplete":
                start_stream_incomplete = True
            start_records_by_seq[seq] = rec

    for ar in approval_recs:
        if ar["ref"] not in evaluated_approvals:
            ab = ar["payload"].get("body") if isinstance(ar["payload"].get("body"), dict) else {}
            chg = ab.get("change")
            tr = opened.get(chg) if type(chg) is str else None
            pr = None
            if (
                tr is not None
                and single_start_stream is not None
                and tr["payload"].get("stream") == single_start_stream
                and type(tr["payload"].get("seq")) is int
            ):
                pr = start_records_by_seq.get(tr["payload"]["seq"] - 1)
            else:
                tr = None
            eval_approval(ar, tr, pr)

    if trusted_chain is not None:
        dep_found = any(
            r["kind_path"] == "provenance.r5e.io/v2/Deployment" and r["ref"] == trusted_chain for r in opened.values()
        )
        if not dep_found and not start_stream_failed:
            add(2, trusted_chain, "start", "incomplete", "chain_start_not_carried", None)
            start_stream_incomplete = True

    # Ruling 2: when trusted_chain + trusted_roots are both provided, enforce pinned_roots <= head_roots
    omit_start_member = False
    if (
        trusted_chain is not None
        and trusted_roots is not None
        and not start_stream_failed
        and not start_stream_incomplete
    ):
        ok_seqs = sorted(k for k in start_records_by_seq if k >= 2 and start_records_by_seq[k]["start_res"] == "ok")
        if ok_seqs:
            head_rec = start_records_by_seq[ok_seqs[-1]]
            head_roots = {r["key"] for r in head_rec["payload"]["body"]["roots"]}
            missing_pinned = sorted(
                (rk for rk in trusted_roots if rk not in head_roots),
                key=lambda s: s.encode("utf-8"),
            )
            if missing_pinned:
                # Replace head_rec's single start finding with pinned_root_not_in_chain
                for f in findings:
                    if f["layer"] == 2 and f["subject"] == head_rec["ref"] and f["check"] == "start":
                        f["result"] = "failed"
                        f["code"] = "pinned_root_not_in_chain"
                        f["about"] = missing_pinned[0]
                        break
                head_rec["start_res"] = "failed"
                head_rec["start_code"] = "pinned_root_not_in_chain"
                start_stream_failed = True
                omit_start_member = True

    # Build authenticated root-set revisions R_i (A12 §4.2 — always anchored by trustedChain)
    @dataclass
    class RootRevision:
        ref: str | None
        roots: set[str]
        threshold: int
        admitted_at: datetime.datetime | None  # None means -infinity
        superseded_by: dict[str, Any] | None

    revisions: list[RootRevision] = []
    start_incomplete_for_authority = False
    if use_root_authority and trusted_chain is not None:
        if start_stream_failed:
            revisions = []
        elif start_stream_incomplete:
            start_incomplete_for_authority = True
        else:
            seqs = sorted(k for k in start_records_by_seq if k >= 2 and start_records_by_seq[k]["start_res"] == "ok")
            for i, sq in enumerate(seqs):
                srec = start_records_by_seq[sq]
                sup = start_records_by_seq[seqs[i + 1]] if i + 1 < len(seqs) else None
                revisions.append(
                    RootRevision(
                        ref=srec["ref"],
                        roots={r["key"] for r in srec["payload"]["body"]["roots"]},
                        threshold=srec["payload"]["body"]["threshold"],
                        admitted_at=parse_instant(srec["payload"]["capturedAt"]),
                        superseded_by=sup,
                    )
                )

    # Layer 2: A5 + A6 + A12 R1 Authority Walk
    if use_root_authority:
        all_known_roots: set[str] = set()
        for rev in revisions:
            all_known_roots |= rev.roots

        auth_links: dict[str, dict[str, Any]] = {
            rref: rec for rref, rec in opened.items()
            if rec["kind_path"] in ("provenance.r5e.io/v2/Endorsement", "provenance.r5e.io/v2/Badge")
            and rec["all_sigs_ok"] and rec["body_res"] == "ok" and rec["def_authenticated"]
        }
        auth_revs: list[dict[str, Any]] = [
            rec for rec in opened.values()
            if rec["kind_path"] == "provenance.r5e.io/v2/Revocation"
            and rec["all_sigs_ok"] and rec["body_res"] == "ok" and rec["def_authenticated"]
        ]

        def link_covers(link: dict[str, Any], rec: dict[str, Any]) -> bool:
            lb = link["payload"]["body"]
            rp = rec["payload"]
            if rec["kind_path"] not in lb["kinds"]:
                return False
            stream_val = rp["body"]["stream"] if rec["kind_path"] == "provenance.r5e.io/v2/EpochSeal" else rp["stream"]
            if "streamPrefixes" in lb and not any(stream_val.startswith(p) for p in lb["streamPrefixes"]):
                return False
            if "actorPrefixes" in lb and not any(rp["actor"].startswith(p) for p in lb["actorPrefixes"]):
                return False
            if "actsFor" in lb and rp.get("onBehalfOf") != lb["actsFor"]:
                return False
            t = parse_instant(rp["capturedAt"])
            return parse_instant(lb["notBefore"]) <= t <= parse_instant(lb["notAfter"])

        def child_narrows(parent: dict[str, Any], child: dict[str, Any]) -> bool:
            pb = parent["payload"]["body"]
            cb = child["payload"]["body"]
            if not pb.get("mayEndorse", False):
                return False
            if not set(cb["kinds"]).issubset(set(pb["kinds"])):
                return False
            if parse_instant(cb["notBefore"]) < parse_instant(pb["notBefore"]) or parse_instant(cb["notAfter"]) > parse_instant(pb["notAfter"]):
                return False
            ct = parse_instant(child["payload"]["capturedAt"])
            if not (parse_instant(pb["notBefore"]) <= ct <= parse_instant(pb["notAfter"])):
                return False
            if "streamPrefixes" in pb:
                if "streamPrefixes" not in cb or not all(any(cp.startswith(pp) for pp in pb["streamPrefixes"]) for cp in cb["streamPrefixes"]):
                    return False
            if "actorPrefixes" in pb:
                if "actorPrefixes" not in cb or not all(any(cp.startswith(pp) for pp in pb["actorPrefixes"]) for cp in cb["actorPrefixes"]):
                    return False
            if "actsFor" in pb and cb.get("actsFor") != pb["actsFor"]:
                return False
            return True

        def eval_root_quorum_step(act: dict[str, Any]) -> tuple[str, str, str | None, RootRevision | None]:
            """Returns (status, code, about, R_latest_if_superseded_else_None) for R1 root act."""
            signers = act["signers"]
            if signers[0] not in all_known_roots:
                return ("failed", "no_standing", signers[0], None)
            member_revs = [rv for rv in revisions if set(signers).issubset(rv.roots)]
            if not member_revs:
                outside = sorted(k for k in signers if k not in all_known_roots)
                bad = outside[0] if outside else sorted(signers[1:])[0]
                return ("failed", "no_standing", bad, None)
            act_t = parse_instant(act["payload"]["capturedAt"])
            admitted_revs = [rv for rv in member_revs if rv.admitted_at is None or act_t >= rv.admitted_at]
            if not admitted_revs:
                return ("failed", "not_covered", None, None)
            quorum_revs = [rv for rv in admitted_revs if act["all_sigs_ok"] and len(signers) >= rv.threshold]
            if not quorum_revs:
                return ("failed", "quorum_not_met", None, None)
            if any(rv.superseded_by is None for rv in quorum_revs):
                return ("ok", "ok", None, None)
            r_latest = max(quorum_revs, key=lambda rv: rv.admitted_at or datetime.datetime.min.replace(tzinfo=datetime.timezone.utc))
            return ("superseded", "superseded", r_latest.superseded_by["ref"], r_latest)

        def build_chains_ending_at(link_ref: str) -> list[list[dict[str, Any]]]:
            if link_ref not in auth_links:
                return []
            link = auth_links[link_ref]
            lb = link["payload"]["body"]
            if link["payload"]["issuer"] == lb["subject"]:
                return []
            if "parent" not in lb:
                if link["kind_path"] != "provenance.r5e.io/v2/Endorsement":
                    return []
                st, _, _, _ = eval_root_quorum_step(link)
                if st in ("ok", "superseded"):
                    return [[link]]
                return []
            pref = lb["parent"]
            if pref not in auth_links:
                return []
            parent = auth_links[pref]
            if parent["kind_path"] != "provenance.r5e.io/v2/Endorsement":
                return []
            if link["payload"]["issuer"] != parent["payload"]["body"]["subject"]:
                return []
            if not child_narrows(parent, link):
                return []
            out = []
            for pchain in build_chains_ending_at(pref):
                if len(pchain) < 16 and link not in pchain:
                    out.append(pchain + [link])
            return out

        def target_hangs_from_root(target_ref: str) -> bool:
            cur = auth_links.get(target_ref)
            seen = set()
            while cur is not None and cur["ref"] not in seen:
                seen.add(cur["ref"])
                b = cur["payload"]["body"]
                if "parent" not in b:
                    return cur["kind_path"] == "provenance.r5e.io/v2/Endorsement" and cur["payload"]["issuer"] in all_known_roots
                cur = auth_links.get(b["parent"])
            return False

        def rev_entitlement(rev: dict[str, Any], allow_seals: bool) -> tuple[str, str, str | None]:
            if rev["body_res"] != "ok":
                return ("failed", "not_covered", None)
            tref = rev["payload"]["body"]["target"]
            if tref not in auth_links:
                if tref not in opened:
                    return ("incomplete", "chain_not_carried", tref)
                trec = opened[tref]
                if trec["kind_path"] in ("provenance.r5e.io/v2/Endorsement", "provenance.r5e.io/v2/Badge") and not trec["any_sig_failed"] and trec["body_res"] != "failed":
                    return ("incomplete", "chain_not_carried", tref)
                return ("failed", "not_covered", None)
            target = auth_links[tref]
            signers = rev["signers"]
            # Delegated / subject revocation: exact 1 ml-dsa-87 signature
            if len(signers) == 1 and keyid_alg(signers[0]) == "ml-dsa-87":
                s0 = signers[0]
                # Subject revoking own grant
                if s0 == target["payload"]["body"]["subject"]:
                    return ("ok", "ok", tref)
                # Non-root issuer of target or non-root ancestor
                cur = target
                seen = set()
                while cur is not None and cur["ref"] not in seen:
                    seen.add(cur["ref"])
                    cb = cur["payload"]["body"]
                    if "parent" in cb and cur["payload"]["issuer"] == s0:
                        return ("ok", "ok", tref)
                    if "parent" not in cb:
                        break
                    cur = auth_links.get(cb["parent"])

            # Direct root-signed revocation (R1 Uniform Quorum)
            if target_hangs_from_root(tref):
                st, code, about, r_lat = eval_root_quorum_step(rev)
                if st == "ok":
                    return ("ok", "ok", tref)
                if st == "superseded" and r_lat is not None:
                    e_rec = r_lat.superseded_by
                    assert e_rec is not None
                    if allow_seals and is_sealed_before(rev, parse_instant(e_rec["payload"]["capturedAt"])):
                        return ("ok", "ok", tref)
                    if parse_instant(rev["payload"]["capturedAt"]) >= parse_instant(e_rec["payload"]["capturedAt"]):
                        return ("failed", "ended", e_rec["ref"])
                    return ("incomplete", "time_rests_on_the_signer", e_rec["ref"])
                return ("failed", code, about)
            return ("failed", "no_standing", signers[0])

        def seal_covers(seal: dict[str, Any], rec: dict[str, Any]) -> bool:
            if not seal["all_sigs_ok"] or seal["seal_chain_failed"]:
                return False
            if seal["epoch_res"] == "ok" and rec["ref"] in seal["epoch_events"]:
                return True
            if seal["ref"] in rec["membership_seals"]:
                return True
            return False

        def effective_revocations_for(link_ref: str, allow_seals: bool) -> list[dict[str, Any]]:
            out = []
            for rv in auth_revs:
                if rv["payload"]["body"]["target"] == link_ref:
                    res, _, _ = rev_entitlement(rv, allow_seals=allow_seals)
                    if res == "ok":
                        out.append(rv)
            return out

        def seal_qualifies(seal: dict[str, Any]) -> bool:
            """A6 §4.4 / A12 §4.4 Condition 3 (no circular seal dependency)."""
            if not seal["all_sigs_ok"] or seal["seal_chain_failed"] or not seal["def_authenticated"]:
                return False
            sealer_kid = seal["payload"]["issuer"]
            # Find unbroken EpochSeal chains covering seal's stream
            candidate_chains = []
            for lref, lrec in auth_links.items():
                if lrec["payload"]["body"]["subject"] == sealer_kid:
                    for ch in build_chains_ending_at(lref):
                        if all(link_covers(lnk, seal) for lnk in ch):
                            if not any(effective_revocations_for(lnk["ref"], allow_seals=False) for lnk in ch):
                                candidate_chains.append(ch)
            # Check if any chain's L0 satisfies an open (superseded_by is None) revision
            for ch in candidate_chains:
                st, _, _, _ = eval_root_quorum_step(ch[0])
                if st == "ok":
                    return True
            # Or sealer holds ANY unbroken EpochSeal chain for seal.body.stream anchored at an open revision
            if candidate_chains:
                stream_to_seal = seal["payload"]["body"]["stream"]
                for lref, lrec in auth_links.items():
                    if lrec["payload"]["body"]["subject"] == sealer_kid:
                        for ch in build_chains_ending_at(lref):
                            if any(effective_revocations_for(lnk["ref"], allow_seals=False) for lnk in ch):
                                continue
                            st, _, _, _ = eval_root_quorum_step(ch[0])
                            if st != "ok":
                                continue
                            if all(
                                "provenance.r5e.io/v2/EpochSeal" in lnk["payload"]["body"]["kinds"]
                                and ("streamPrefixes" not in lnk["payload"]["body"] or any(stream_to_seal.startswith(p) for p in lnk["payload"]["body"]["streamPrefixes"]))
                                for lnk in ch
                            ):
                                return True
            return False

        def is_sealed_before(rec: dict[str, Any], cutoff: datetime.datetime) -> bool:
            for srec in checked_seals:
                if seal_covers(srec, rec) and parse_instant(srec["payload"]["capturedAt"]) < cutoff:
                    if seal_qualifies(srec):
                        return True
            return False

        def compare_step_vs_above_ending(step: dict[str, Any], ending_rec: dict[str, Any]) -> tuple[str, str | None]:
            e_time = parse_instant(ending_rec["payload"]["capturedAt"])
            if is_sealed_before(step, e_time):
                return ("ok", None)
            if parse_instant(step["payload"]["capturedAt"]) >= e_time:
                return ("ended", ending_rec["ref"])
            return ("time_rests_on_the_signer", ending_rec["ref"])

        def eval_chain_endings(chain: list[dict[str, Any]], leaf_rec: dict[str, Any]) -> tuple[str, str | None]:
            steps = chain + [leaf_rec]
            outcomes: list[tuple[str, str]] = []
            # Check L0 against root-set supersession
            st, _, _, r_lat = eval_root_quorum_step(chain[0])
            if st == "superseded" and r_lat is not None and r_lat.superseded_by is not None:
                oc, ref = compare_step_vs_above_ending(chain[0], r_lat.superseded_by)
                if oc != "ok" and ref is not None:
                    outcomes.append((oc, ref))
            # Check Revocations on each link Lk compared against steps Lk+1 .. leaf_rec
            for idx_k, lk in enumerate(chain):
                for rv in effective_revocations_for(lk["ref"], allow_seals=True):
                    for later_step in steps[idx_k + 1 :]:
                        oc, ref = compare_step_vs_above_ending(later_step, rv)
                        if oc != "ok" and ref is not None:
                            outcomes.append((oc, ref))
            ended_refs = sorted(r for oc, r in outcomes if oc == "ended")
            if ended_refs:
                return ("ended", ended_refs[0])
            t_refs = sorted(r for oc, r in outcomes if oc == "time_rests_on_the_signer")
            if t_refs:
                return ("time_rests_on_the_signer", t_refs[0])
            return ("ok", None)

        for rref, rec in opened.items():
            kp = rec["kind_path"]
            if kp in AUTHORITY_EXEMPT_KINDS:
                continue
            if start_incomplete_for_authority:
                add(2, rref, "authority", "incomplete", "chain_not_carried", trusted_chain)
                continue
            if rec["core_def_mismatch"]:
                add(2, rref, "authority", "failed", "core_definition_mismatch", rec["payload"]["schemaRef"])
                continue
            if rec["body_res"] == "ok" and rec["all_sigs_ok"] and not rec["def_authenticated"]:
                add(
                    2,
                    rref,
                    "authority",
                    "failed" if rec["pub_res"] == "failed" else "incomplete",
                    "unauthenticated_definition",
                    rec["payload"]["schemaRef"],
                )
                continue

            if kp == "provenance.r5e.io/v2/Endorsement" or kp == "provenance.r5e.io/v2/Badge":
                if rec["body_res"] != "ok":
                    add(2, rref, "authority", "failed", "not_covered", None)
                    continue
                b = rec["payload"]["body"]
                if "parent" not in b:
                    if rec["payload"]["issuer"] == b["subject"] or b["subject"] in rec["signers"]:
                        add(2, rref, "authority", "failed", "not_covered", None)
                        continue
                    if kp != "provenance.r5e.io/v2/Endorsement":
                        add(2, rref, "authority", "failed", "no_standing", rec["payload"]["issuer"])
                        continue
                    st, code, about, r_lat = eval_root_quorum_step(rec)
                    if st == "ok":
                        add(2, rref, "authority", "ok", "ok", rec["payload"]["issuer"])
                    elif st == "superseded" and r_lat is not None and r_lat.superseded_by is not None:
                        oc, eref = compare_step_vs_above_ending(rec, r_lat.superseded_by)
                        if oc == "ok":
                            add(2, rref, "authority", "ok", "ok", rec["payload"]["issuer"])
                        elif oc == "ended":
                            add(2, rref, "authority", "failed", "ended", eref)
                        else:
                            add(2, rref, "authority", "incomplete", "time_rests_on_the_signer", eref)
                    else:
                        add(2, rref, "authority", "failed", code, about)
                    continue
                else:
                    pref = b["parent"]
                    pchains = [
                        ch for ch in build_chains_ending_at(pref)
                        if ch[-1]["payload"]["body"]["subject"] == rec["payload"]["issuer"]
                        and child_narrows(ch[-1], rec)
                        and rec["payload"]["issuer"] != b["subject"]
                    ]
                    if not pchains:
                        add(2, rref, "authority", "failed", "not_covered", None)
                        continue
                    ok_found = False
                    inc_refs, end_refs = [], []
                    for ch in pchains:
                        oc, eref = eval_chain_endings(ch, rec)
                        if oc == "ok":
                            ok_found = True
                        elif oc == "time_rests_on_the_signer" and eref:
                            inc_refs.append(eref)
                        elif oc == "ended" and eref:
                            end_refs.append(eref)
                    if ok_found:
                        add(2, rref, "authority", "ok", "ok", pref)
                    elif inc_refs:
                        add(2, rref, "authority", "incomplete", "time_rests_on_the_signer", sorted(inc_refs)[0])
                    else:
                        add(2, rref, "authority", "failed", "ended", sorted(end_refs)[0])
                    continue

            if kp == "provenance.r5e.io/v2/Revocation":
                res, code, about = rev_entitlement(rec, allow_seals=True)
                add(2, rref, "authority", res, code, about)
                continue

            # Ordinary record
            issuer = rec["payload"]["issuer"]
            candidates = []
            for lref, lrec in auth_links.items():
                if lrec["payload"]["body"]["subject"] == issuer:
                    for ch in build_chains_ending_at(lref):
                        if all(link_covers(lnk, rec) for lnk in ch):
                            candidates.append(ch)
            if candidates:
                ok_last, inc_refs, end_refs = [], [], []
                for ch in candidates:
                    oc, eref = eval_chain_endings(ch, rec)
                    if oc == "ok":
                        ok_last.append(ch[-1]["ref"])
                    elif oc == "time_rests_on_the_signer" and eref:
                        inc_refs.append(eref)
                    elif oc == "ended" and eref:
                        end_refs.append(eref)
                if ok_last:
                    add(2, rref, "authority", "ok", "ok", sorted(ok_last)[0])
                elif inc_refs:
                    add(2, rref, "authority", "incomplete", "time_rests_on_the_signer", sorted(inc_refs)[0])
                else:
                    add(2, rref, "authority", "failed", "ended", sorted(end_refs)[0])
            else:
                has_any_link = any(lrec["payload"]["body"]["subject"] == issuer for lrec in auth_links.values())
                if not has_any_link and issuer not in all_known_roots:
                    add(2, rref, "authority", "failed", "no_standing", issuer)
                else:
                    add(2, rref, "authority", "failed", "not_covered", None)

    findings.sort(
        key=lambda f: (
            f["layer"],
            f["subject"].encode("utf-8"),
            f["check"].encode("utf-8"),
            f["code"].encode("utf-8"),
            (f["about"] or "").encode("utf-8"),
        )
    )
    summary = {
        "failed": sum(1 for f in findings if f["result"] == "failed"),
        "incomplete": sum(1 for f in findings if f["result"] == "incomplete"),
        "ok": sum(1 for f in findings if f["result"] == "ok"),
    }
    report: dict[str, Any] = {
        "findings": findings,
        "format": "r5e.provenance-verify-report/v2",
        "summary": summary,
    }
    # Top-level start member when ChainStarted at seq 1 has start == ok (omitted on pinned_root_not_in_chain)
    if not omit_start_member and 1 in start_records_by_seq and start_records_by_seq[1]["start_res"] == "ok":
        cs = start_records_by_seq[1]
        head_seq = 1
        head_rec = cs
        while (head_seq + 1) in start_records_by_seq and start_records_by_seq[head_seq + 1]["start_res"] == "ok":
            head_seq += 1
            head_rec = start_records_by_seq[head_seq]
        dep_ref = start_records_by_seq[2]["ref"] if (2 in start_records_by_seq and start_records_by_seq[2]["start_res"] == "ok") else None
        report["start"] = {
            "chain": dep_ref,
            "deployment": cs["payload"]["body"]["deployment"],
            "headCapturedAt": head_rec["payload"]["capturedAt"],
            "headRef": head_rec["ref"],
            "headSeq": head_seq,
            "stream": cs["payload"]["stream"],
        }
    # Top-level definitions visibility for opened non-base extension records (omitted when empty)
    ext_def_pairs: set[tuple[str, str]] = set()
    for rec in opened.values():
        kp = rec["kind_path"]
        sref = rec["payload"].get("schemaRef")
        if kp is not None and not is_core_or_provenance(kp) and type(sref) is str:
            ext_def_pairs.add((kp, sref))
    if ext_def_pairs:
        defs_report = []
        for kp, sref in sorted(ext_def_pairs, key=lambda pair: (pair[0].encode("utf-8"), pair[1].encode("utf-8"))):
            r5e_matches = sorted(
                (
                    pub_ref
                    for pub_ref, pub_issuer, k, dref in pub_statements
                    if pub_issuer in r5e_endorsers and k == kp and dref == sref
                ),
                key=lambda s: s.encode("utf-8"),
            )
            defs_report.append(
                {
                    "kind": kp,
                    "r5eEndorsed": bool(r5e_matches),
                    "r5eEndorsementRef": r5e_matches[0] if r5e_matches else None,
                    "schemaRef": sref,
                }
            )
        report["definitions"] = defs_report

    return report


# ===========================================================================
# 6. Case Builder Helpers
# ===========================================================================

class KeyPool:
    def __init__(self):
        self._mldsa: dict[str, MlDsa87Key] = {}
        self._es384: dict[str, Es384Key] = {}
        self._es256: dict[str, Es256Key] = {}
        self._ed25519: dict[str, Ed25519Key] = {}

    def mldsa(self, name: str) -> MlDsa87Key:
        if name not in self._mldsa:
            self._mldsa[name] = MlDsa87Key(name)
        return self._mldsa[name]

    def es384(self, name: str) -> Es384Key:
        if name not in self._es384:
            self._es384[name] = Es384Key(name)
        return self._es384[name]

    def es256(self, name: str, sha256_kid: bool = False) -> Es256Key:
        k = f"{name}:{sha256_kid}"
        if k not in self._es256:
            self._es256[k] = Es256Key(name, use_sha256_kid=sha256_kid)
        return self._es256[k]

    def ed25519(self, name: str, sha256_kid: bool = False) -> Ed25519Key:
        k = f"{name}:{sha256_kid}"
        if k not in self._ed25519:
            self._ed25519[k] = Ed25519Key(name, use_sha256_kid=sha256_kid)
        return self._ed25519[k]


class BundleBuilder:
    def __init__(self, base_idx: dict[str, str]):
        self.base_idx = base_idx
        self.records: list[dict[str, Any]] = []
        self.blobs: dict[str, dict[str, str]] = {}
        self.keys: dict[str, dict[str, str]] = {}
        self.seals: list[str] = []
        self.proofs: list[dict[str, Any]] = []
        self.publication_proofs: list[dict[str, Any]] = []
        self.scope_at: list[dict[str, Any]] = []
        self.checkpoints: list[str] = []
        self.omissions: list[dict[str, Any]] = []
        self.trusted_profiles: list[str] = []

    def add_key(self, key_obj: dict[str, str]) -> None:
        self.keys[key_obj["keyid"]] = key_obj

    def add_blob(self, raw: bytes, media_type: str = "application/json", ref_override: str | None = None) -> str:
        r = ref_override or bytes_ref_sha384(raw)
        self.blobs[r] = {"base64": b64(raw), "mediaType": media_type, "ref": r}
        return r

    def add_json_blob(self, obj: Any) -> str:
        return self.add_blob(encode_canonical_json(obj), "application/json")

    def make_profile(
        self,
        bindings: list[dict[str, Any]],
        trust: bool = True,
        schema_overrides: dict[str, str] | None = None,
    ) -> str:
        policy_ref = self.add_blob(b'permit (principal, action, resource);', "text/plain")
        schemas_map = dict(self.base_idx)
        if schema_overrides:
            schemas_map.update(schema_overrides)
        prof = {
            "authority": {"bindings": bindings, "checkpointKeys": []},
            "deploymentPolicyRef": policy_ref,
            "durability": {
                "failureDomain": "conformance vectors",
                "onFailure": "refuse",
                "requiredPayloads": "submitted",
            },
            "format": "r5e.capture-profile/v2",
            "policyRequiredKinds": [],
            "schemas": schemas_map,
        }
        pref = self.add_json_blob(prof)
        if trust and pref not in self.trusted_profiles:
            self.trusted_profiles.append(pref)
        return pref

    def add_record(
        self,
        kind: str,
        body: dict[str, Any],
        signers: list[Any],
        stream: str,
        seq: int,
        previous: str | None,
        captured_at: str,
        profile_ref: str,
        actor: str = "urn:r5e:gateway:vectors",
        api_version: str = "provenance.r5e.io/v2",
        schema_ref_override: str | None = None,
        sig_mutator: Any = None,
        external_mu: bool = False,
        ctx_override: bytes = b"",
        high_s_indices: set[int] | None = None,
        ref_override: str | None = None,
        omit_key_indices: set[int] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        kind_path = f"{api_version}/{kind}"
        payload = {
            "actor": actor,
            "apiVersion": api_version,
            "body": body,
            "capturedAt": captured_at,
            "issuer": signers[0].keyid,
            "kind": kind,
            "previous": previous,
            "profileRef": profile_ref,
            "schemaRef": schema_ref_override or self.base_idx[kind_path],
            "seq": seq,
            "session": "urn:r5e:session:vectors:cnsa2",
            "stream": stream,
        }
        p_bytes = encode_canonical_json(payload)
        pae = dsse_pae(DSSE_PAYLOAD_TYPE_V2, p_bytes)
        sigs = []
        for idx, sk in enumerate(signers):
            if not omit_key_indices or idx not in omit_key_indices:
                self.add_key(sk.key_obj())
            if isinstance(sk, MlDsa87Key):
                if external_mu:
                    sb = sk.sign_external_mu(pae)
                else:
                    sb = sk.sign(pae, ctx=ctx_override)
            elif isinstance(sk, Es384Key):
                sb = sk.sign(pae, high_s=bool(high_s_indices and idx in high_s_indices))
            else:
                sb = sk.sign(pae)
            if sig_mutator is not None and idx == 0:
                sb = sig_mutator(sb, pae, sk)
            sigs.append({"keyid": sk.keyid, "sig": b64(sb)})
        rref = ref_override or evidence_ref_sha384(p_bytes)
        rec_entry = {
            "envelope": {
                "payload": b64(p_bytes),
                "payloadType": DSSE_PAYLOAD_TYPE_V2,
                "signatures": sigs,
            },
            "ref": rref,
        }
        self.records.append(rec_entry)
        return rref, payload

    def add_publication(
        self,
        pub_key: Any,
        captured_at: str = "2026-12-03T00:00:00Z",
        extra_defs: dict[str, str] | None = None,
    ) -> tuple[str, str]:
        pub_prof = self.make_profile(
            [
                {
                    "actorPrefixes": ["urn:r5e:publisher:"],
                    "issuerKeys": [pub_key.keyid],
                    "sealerKeys": [],
                    "streamPrefix": "urn:r5e:stream:publisher:",
                }
            ]
        )
        all_defs = dict(self.base_idx)
        if extra_defs:
            all_defs.update(extra_defs)
        defs_list = [{"definition": ref, "kind": kp} for kp, ref in sorted(all_defs.items())]
        ref, _ = self.add_record(
            kind="DefinitionPublished",
            body={"definitions": defs_list},
            signers=[pub_key],
            stream="urn:r5e:stream:publisher:api:cnsa2",
            seq=1,
            previous=None,
            captured_at=captured_at,
            profile_ref=pub_prof,
            actor="urn:r5e:publisher:r5e",
        )
        return ref, pub_prof

    def add_tool_call(
        self,
        signer: Any,
        profile_ref: str,
        stream: str = "urn:r5e:stream:vectors:gateway:0",
        seq: int = 1,
        previous: str | None = None,
        captured_at: str = "2026-12-03T12:00:00Z",
        cmd: str = "ls -la",
        **kwargs: Any,
    ) -> tuple[str, dict[str, Any]]:
        content_bytes = encode_canonical_json({"command": cmd})
        cref = self.add_blob(content_bytes, "application/json")
        return self.add_record(
            kind="ToolCall",
            body={"contentRef": cref, "mediaType": "application/json", "size": len(content_bytes), "tool": "Bash"},
            signers=[signer],
            stream=stream,
            seq=seq,
            previous=previous,
            captured_at=captured_at,
            profile_ref=profile_ref,
            **kwargs,
        )

    def add_epoch_seal(
        self,
        sealer_key: Any,
        profile_ref: str,
        sealed_stream: str,
        event_refs: list[str],
        first_seq: int = 1,
        seal_seq: int = 1,
        prev_seal_ref: str | None = None,
        captured_at: str = "2026-12-03T12:05:00Z",
        add_proof_indices: list[int] | None = None,
        seal_stream: str = "urn:r5e:stream:vectors:control",
    ) -> str:
        manifest = {"events": event_refs, "format": "r5e.provenance-epoch/v2"}
        mref = self.add_json_blob(manifest)
        digests = [bytes.fromhex(ev.split(":", 2)[2]) for ev in event_refs]
        root = "sha384:" + merkle_root_bytes_sha384(digests).hex()
        body: dict[str, Any] = {
            "firstSeq": first_seq,
            "lastSeq": first_seq + len(event_refs) - 1,
            "manifestRef": mref,
            "root": root,
            "stream": sealed_stream,
        }
        if prev_seal_ref is not None:
            body["previousSeal"] = prev_seal_ref
        sref, _ = self.add_record(
            kind="EpochSeal",
            body=body,
            signers=[sealer_key],
            stream=seal_stream,
            seq=seal_seq,
            previous=prev_seal_ref,
            captured_at=captured_at,
            profile_ref=profile_ref,
        )
        self.seals.append(sref)
        for idx in add_proof_indices or []:
            self.proofs.append(
                {
                    "index": idx,
                    "record": event_refs[idx],
                    "seal": sref,
                    "siblings": merkle_proof_sha384(digests, idx),
                }
            )
        return sref

    def build(self) -> dict[str, Any]:
        return {
            "blobs": [self.blobs[k] for k in sorted(self.blobs)],
            "checkpoints": list(self.checkpoints),
            "format": "r5e.provenance-export/v2",
            "keys": [self.keys[k] for k in sorted(self.keys)],
            "omissions": list(self.omissions),
            "proofs": list(self.proofs),
            "publicationProofs": list(self.publication_proofs),
            "records": list(self.records),
            "scope": {"at": list(self.scope_at), "query": {"session": "urn:r5e:session:vectors:cnsa2"}},
            "seals": list(self.seals),
        }


def _root_entry(key_obj: Any, custody: str = "hsm", holder: str = "org") -> dict[str, Any]:
    return {"custody": custody, "holder": holder, "key": key_obj.keyid, "publicKey": key_obj.pub_obj()}


def _setup_genesis(
    bb: BundleBuilder,
    pub_key: Any,
    boot_key: Any,
    roots: list[Any],
    threshold: int,
    claimed_by: Any,
    custodians: list[tuple[str, Any]] | None = None,
    recovery_keys: list[Any] | None = None,
    suite_val: Any = SUITE_CNSA2_V1,
    include_suite: bool = True,
    extra_start_issuers: list[Any] | None = None,
    extra_sealer_keys: list[Any] | None = None,
    cs_time: str = "2026-12-03T10:00:00Z",
    dep_time: str = "2026-12-03T10:01:00Z",
    cs_schema_override: str | None = None,
    add_pub: bool = True,
    extra_defs: dict[str, str] | None = None,
) -> tuple[str | None, str, str, str]:
    pub_ref = None
    if add_pub:
        pub_ref, _ = bb.add_publication(pub_key, extra_defs=extra_defs)
    else:
        pub_ref = evidence_ref_sha384(b"uncarried-pub")
    start_issuers = [boot_key.keyid] + [k.keyid for k in (extra_start_issuers or [])]
    start_schema_overrides: dict[str, str] = {}
    if extra_defs:
        start_schema_overrides.update(extra_defs)
    if cs_schema_override:
        start_schema_overrides["provenance.r5e.io/v2/ChainStarted"] = cs_schema_override
    start_prof = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:node:", "urn:r5e:gateway:"],
                "issuerKeys": sorted(set(start_issuers)),
                "sealerKeys": [k.keyid for k in (extra_sealer_keys or [])],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides=start_schema_overrides or None,
    )
    cs_defs = dict(bb.base_idx)
    if extra_defs:
        cs_defs.update(extra_defs)
    defs_list = [{"definition": ref, "kind": kp} for kp, ref in sorted(cs_defs.items())]
    cs_body: dict[str, Any] = {
        "bootstrap": boot_key.keyid,
        "bootstrapKey": boot_key.pub_obj(),
        "definitions": defs_list,
        "deployment": "vectors",
        "publication": pub_ref,
        "publisher": pub_key.keyid,
    }
    if include_suite:
        cs_body["suite"] = suite_val
    cs_ref, _ = bb.add_record(
        kind="ChainStarted",
        body=cs_body,
        signers=[boot_key],
        stream="urn:r5e:stream:vectors:start",
        seq=1,
        previous=None,
        captured_at=cs_time,
        profile_ref=start_prof,
        actor="urn:r5e:node:vectors",
        schema_ref_override=cs_schema_override,
    )
    dep_body: dict[str, Any] = {
        "accepts": cs_ref,
        "bootstrap": boot_key.keyid,
        "claimedBy": claimed_by.keyid,
        "roots": [_root_entry(r, custody="hardware" if r.algorithm == "es384" else "hsm") for r in roots],
        "threshold": threshold,
    }
    if custodians:
        dep_body["custodians"] = [{"identity": cid, "key": ck.keyid} for cid, ck in custodians]
    if recovery_keys:
        dep_body["recoveryKeys"] = [rk.keyid for rk in recovery_keys]
    dep_ref, _ = bb.add_record(
        kind="Deployment",
        body=dep_body,
        signers=[boot_key, claimed_by],
        stream="urn:r5e:stream:vectors:start",
        seq=2,
        previous=cs_ref,
        captured_at=dep_time,
        profile_ref=start_prof,
        actor="urn:r5e:node:vectors",
    )
    return pub_ref, cs_ref, dep_ref, start_prof


def _make_all_cases(kp: KeyPool, base_idx: dict[str, str], base_defs: dict[str, dict[str, Any]]) -> list[tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any]]]:
    """Returns list of (name, category, case_meta, bundle, expected_report)."""
    cases: list[tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any]]] = []

    pub = kp.mldsa("publisher")
    boot = kp.mldsa("bootstrap")
    r_pqc = kp.mldsa("root-pqc-1")
    r_pqc2 = kp.mldsa("root-pqc-2")
    r_hw = kp.es384("root-hw-1")
    r_hw2 = kp.es384("root-hw-2")
    cust1 = kp.mldsa("custodian-1")
    cust2 = kp.mldsa("custodian-2")
    rec1 = kp.mldsa("recovery-1")
    op = kp.mldsa("operator-O")
    gw = kp.mldsa("gateway-G")
    sealer = kp.mldsa("sealer-S")
    worker = kp.mldsa("worker-W")
    stray = kp.mldsa("stray-key")
    nonroot = kp.mldsa("non-root")

    def register(
        name: str,
        category: str,
        desc: str,
        bb: BundleBuilder,
        trusted_chain: str | None = None,
        trusted_roots: list[str] | None = None,
        trusted_publishers: list[str] | None = None,
        r5e_endorsers: list[str] | None = None,
        expect_failed: int | None = None,
        expect_incomplete: int | None = None,
        must_have_findings: list[tuple[int, str, str, str]] | None = None,
    ) -> dict[str, Any]:
        bundle = bb.build()
        case_meta: dict[str, Any] = {
            "description": desc,
            "minStartSeq": None,
            "name": name,
            "trustedChain": trusted_chain,
            "trustedProfiles": sorted(bb.trusted_profiles),
            "trustedPublishers": trusted_publishers if trusted_publishers is not None else [pub.keyid],
            "trustedRoots": trusted_roots,
        }
        if r5e_endorsers is not None:
            case_meta["r5eEndorsers"] = r5e_endorsers
        rep = verify_cnsa2_bundle(bundle, case_meta, base_idx, base_defs)
        if expect_failed is not None:
            assert rep["summary"]["failed"] == expect_failed, f"{name}: failed={rep['summary']['failed']} != {expect_failed}\n{[f for f in rep['findings'] if f['result']!='ok']}"
        if expect_incomplete is not None:
            assert rep["summary"]["incomplete"] == expect_incomplete, f"{name}: incomplete={rep['summary']['incomplete']} != {expect_incomplete}\n{[f for f in rep['findings'] if f['result']!='ok']}"
        for layer, check, res, code in must_have_findings or []:
            assert any(
                f["layer"] == layer and f["check"] == check and f["result"] == res and f["code"] == code
                for f in rep["findings"]
            ), f"{name}: missing expected finding ({layer}, {check}, {res}, {code}); got {[f for f in rep['findings'] if f['result']!='ok']}"
        cases.append((name, category, case_meta, bundle, rep))
        return rep

    def std_work_profile(bb: BundleBuilder, issuers: list[Any], sealers: list[Any] | None = None) -> str:
        return bb.make_profile(
            [
                {
                    "actorPrefixes": ["urn:r5e:gateway:", "urn:r5e:node:"],
                    "issuerKeys": sorted({k.keyid for k in issuers}),
                    "sealerKeys": sorted({k.keyid for k in (sealers or [])}),
                    "streamPrefix": "urn:r5e:stream:vectors:",
                }
            ]
        )

    # =======================================================================
    # GROUP A: POSITIVE CHAINS (14 cases)
    # =======================================================================

    # 1. valid-single-record-ml-dsa-87
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [gw])
    bb.add_tool_call(gw, prof)
    register("valid-single-record-ml-dsa-87", "positive", "Single ToolCall signed with FIPS 204 ML-DSA-87 under SHA-384 and trusted profile.", bb, expect_failed=0, expect_incomplete=0)

    # 2. valid-cnsa2-genesis-and-endorsement (pure ml-dsa-87 root, threshold 1)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("valid-cnsa2-genesis-and-endorsement", "positive", "Pure ML-DSA-87 root genesis (threshold 1), parentless Endorsement L0, and ToolCall pinned via trustedChain.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 3. valid-single-record-es384-root-co-sig (hybrid [R_pqc, R_hw], threshold 2, claimedBy = R_pqc)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("valid-single-record-es384-root-co-sig", "positive", "Hybrid [ml-dsa-87, es384] root set (threshold 2, n_es384 < threshold, Deployment.claimedBy = ml-dsa-87) co-signing L0 for ML-DSA-87 gateway ToolCall.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 4. valid-quorum-l0-endorsement-es384-ml-dsa-87 (es384 root as Signer 1 co-signed by ml-dsa-87 root)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_hw, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_hw, r_pqc], "urn:r5e:stream:vectors:auth", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("valid-quorum-l0-endorsement-es384-ml-dsa-87", "positive", "Parentless Endorsement L0 with ES384 root as Signer 1 co-signed by ML-DSA-87 root meeting threshold 2.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 5. valid-quorum-root-revocation-es384-ml-dsa-87
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, r_hw, gw, sealer], [sealer])
    l0_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof)
    w_ref, _ = bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:00:00Z")
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:gateway:0", [w_ref], captured_at="2026-12-03T12:05:00Z")
    bb.add_record("Revocation", {"reason": "scheduled key retirement", "target": l0_gw}, [r_hw, r_pqc], "urn:r5e:stream:vectors:auth:rev", 1, None, "2026-12-03T12:10:00Z", prof)
    register("valid-quorum-root-revocation-es384-ml-dsa-87", "positive", "Direct root-signed Revocation co-signed by [es384, ml-dsa-87] root quorum after qualifying seal.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 6. valid-external-mu-ml-dsa-87
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [gw])
    bb.add_tool_call(gw, prof, external_mu=True)
    register("valid-external-mu-ml-dsa-87", "positive", "ML-DSA-87 signature produced via FIPS 204 external-mu signing, verified over original DSSEv1 PAE with empty ctx.", bb, expect_failed=0, expect_incomplete=0)

    # 7. valid-sealed-stream-sha384
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw, sealer], [sealer])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof)
    e1, _ = bb.add_tool_call(gw, prof, seq=1, previous=None, captured_at="2026-12-03T12:00:01Z", cmd="step-1")
    e2, _ = bb.add_tool_call(gw, prof, seq=2, previous=e1, captured_at="2026-12-03T12:00:02Z", cmd="step-2")
    e3, _ = bb.add_tool_call(gw, prof, seq=3, previous=e2, captured_at="2026-12-03T12:00:03Z", cmd="step-3")
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:gateway:0", [e1, e2, e3], captured_at="2026-12-03T12:05:00Z", add_proof_indices=[1])
    register("valid-sealed-stream-sha384", "positive", "Three-record stream sealed with RFC 9162 SHA-384 EpochSeal, manifest, and SHA-384 Merkle inclusion proof.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0, must_have_findings=[(3, "epoch", "ok", "ok"), (3, "membership", "ok", "ok")])

    # 8. valid-badge-ml-dsa-87
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw, worker])
    l0_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": True, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Badge", {"holder": "workload", "kinds": ["provenance.r5e.io/v2/ToolCall"], "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": l0_gw, "subject": worker.keyid, "subjectKey": worker.pub_obj()}, [gw, worker], "urn:r5e:stream:vectors:auth:badge", 1, None, "2026-12-03T11:30:00Z", prof)
    bb.add_tool_call(worker, prof)
    register("valid-badge-ml-dsa-87", "positive", "Hybrid root quorum -> ML-DSA-87 gateway Endorsement -> two-signature ML-DSA-87 Badge -> ML-DSA-87 worker ToolCall.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 9. valid-roots-changed-quorum-cnsa2
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(
        bb, pub, boot, [r_pqc, r_hw], 2, r_pqc,
        custodians=[("urn:r5e:person:alice", cust1), ("urn:r5e:person:bob", cust2)],
        extra_start_issuers=[r_hw],
    )
    rc_ref, _ = bb.add_record(
        "RootsChanged",
        {
            "authorization": "quorum",
            "chain": dep_ref,
            "reason": "scheduled root rotation",
            "replaces": dep_ref,
            "roots": [_root_entry(r_pqc2, "hsm"), _root_entry(r_hw2, "hardware")],
            "signer": r_hw.keyid,
            "signerKey": r_hw.pub_obj(),
            "threshold": 2,
        },
        [r_hw],
        "urn:r5e:stream:vectors:start",
        3,
        dep_ref,
        "2026-12-03T10:30:00Z",
        start_prof,
        actor="urn:r5e:node:vectors",
    )
    prof = std_work_profile(bb, [r_pqc, r_hw, r_pqc2, gw])
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:alice", "custodianKey": cust1.keyid, "custodianPublicKey": cust1.pub_obj(), "root": r_pqc.keyid}, [r_pqc, cust1], "urn:r5e:stream:vectors:approval:1", 1, None, "2026-12-03T10:31:00Z", prof)
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:bob", "custodianKey": cust2.keyid, "custodianPublicKey": cust2.pub_obj(), "root": r_hw.keyid}, [r_hw, cust2], "urn:r5e:stream:vectors:approval:2", 1, None, "2026-12-03T10:32:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": gw.keyid}, [r_pqc2, r_hw2], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("valid-roots-changed-quorum-cnsa2", "positive", "Quorum RootsChanged proposed by ES384 root with 2 (root, ML-DSA-87 custodian) RootChangeApprovals rotating into new valid hybrid [ml-dsa-87, es384] roots.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 10. valid-roots-changed-recovery-cnsa2
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc, recovery_keys=[rec1], extra_start_issuers=[rec1])
    bb.add_record(
        "RootsChanged",
        {
            "authorization": "recovery",
            "chain": dep_ref,
            "reason": "hardware token loss recovery",
            "replaces": dep_ref,
            "roots": [_root_entry(r_pqc2, "hsm"), _root_entry(r_hw2, "hardware")],
            "signer": rec1.keyid,
            "signerKey": rec1.pub_obj(),
            "threshold": 2,
        },
        [rec1],
        "urn:r5e:stream:vectors:start",
        3,
        dep_ref,
        "2026-12-03T10:30:00Z",
        start_prof,
        actor="urn:r5e:node:vectors",
    )
    prof = std_work_profile(bb, [r_pqc2, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": gw.keyid}, [r_pqc2, r_hw2], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("valid-roots-changed-recovery-cnsa2", "positive", "Single-key ML-DSA-87 cold recoveryKeys RootsChanged rotating into valid PQ-invariant hybrid root set.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 11. valid-delegated-operator-chain (roots -> O -> G, roots -> S siloed)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, op, gw, sealer], [sealer])
    l0_op, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": True, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": op.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:op", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": l0_op, "subject": gw.keyid}, [op], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:10:00Z", prof)
    w_ref, _ = bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:00:00Z")
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:gateway:0", [w_ref], captured_at="2026-12-03T12:05:00Z", add_proof_indices=[0])
    register("valid-delegated-operator-chain", "positive", "Delegated operator pattern: roots [quorum] -> O (excluding EpochSeal) -> G, and roots [quorum] -> S siloed for EpochSeal.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 12. operator-revokes-gateway-sealer-under-root-stays-qualifying-post-seal (e > s)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, op, gw, sealer], [sealer])
    l0_op, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": True, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": op.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:op", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof)
    l1_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": l0_op, "subject": gw.keyid}, [op], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:10:00Z", prof)
    w_ref, _ = bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:00:00Z")
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:gateway:0", [w_ref], captured_at="2026-12-03T12:05:00Z", add_proof_indices=[0])
    bb.add_record("Revocation", {"reason": "gateway key rotated", "target": l1_gw}, [op], "urn:r5e:stream:vectors:auth:rev", 1, None, "2026-12-03T12:10:00Z", prof)
    register("operator-revokes-gateway-sealer-under-root-stays-qualifying-post-seal", "positive", "Operator O revokes O->G at e=12:10Z > s=12:05Z with single ML-DSA-87 sig; root-endorsed sealer S stays qualifying and proves W preceded revocation (ok).", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 13. threshold-changed-same-roots-sealed-pre-change
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(
        bb, pub, boot, [r_pqc, r_pqc2], 1, r_pqc,
        custodians=[("urn:r5e:person:alice", cust1)],
        extra_start_issuers=[r_pqc],
        extra_sealer_keys=[sealer],
        cs_time="2026-12-03T09:59:00Z",
        dep_time="2026-12-03T10:00:00Z",
    )
    prof = std_work_profile(bb, [r_pqc, gw, sealer], [sealer])
    l0_s1, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": sealer.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    l0_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": gw.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 2, l0_s1, "2026-12-03T11:05:00Z", prof)
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:auth:gw", [l0_s1, l0_gw], captured_at="2026-12-03T11:30:00Z")
    rc_ref, _ = bb.add_record(
        "RootsChanged",
        {"authorization": "quorum", "chain": dep_ref, "reason": "raise threshold 1->2", "replaces": dep_ref, "roots": [_root_entry(r_pqc), _root_entry(r_pqc2)], "signer": r_pqc.keyid, "signerKey": r_pqc.pub_obj(), "threshold": 2},
        [r_pqc], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T12:00:00Z", start_prof, actor="urn:r5e:node:vectors",
    )
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:alice", "custodianKey": cust1.keyid, "custodianPublicKey": cust1.pub_obj(), "root": r_pqc.keyid}, [r_pqc, cust1], "urn:r5e:stream:vectors:approval:1", 1, None, "2026-12-03T12:01:00Z", prof)
    # Re-endorse sealer under R_3 (threshold 2) so pre-change seal qualifies under A6 §4.4 / A12 §4.4
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": sealer.keyid}, [r_pqc, r_pqc2], "urn:r5e:stream:vectors:auth:sealer2", 1, None, "2026-12-03T12:02:00Z", prof)
    bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:10:00Z")
    register("threshold-changed-same-roots-sealed-pre-change", "positive", "Threshold-only RootsChanged (1->2 at 12:00Z, identical roots): single-root L0 at 11:00Z sealed by qualifying sealer at 11:30Z < 12:00Z remains ok.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=0)

    # 14. valid-trusted-chain-with-pinned-root-ml-dsa-87 (Ruling 2: trustedChain + trustedRoots combined)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("valid-trusted-chain-with-pinned-root-ml-dsa-87", "positive", "Combined trustedChain + trustedRoots pin on hybrid [ml-dsa-87, es384] deployment (threshold 2): verifies pinned ML-DSA-87 root is in authenticated head root set without weakening threshold 2 quorum.", bb, trusted_chain=dep_ref, trusted_roots=[r_pqc.keyid], expect_failed=0, expect_incomplete=0)

    # =======================================================================
    # GROUP B: CROSS-SUITE CITATION & REVISION-SUPERSESSION EDGE CASES (4 cases)
    # =======================================================================

    # 15. valid-cross-suite-checkpoint-citation (incomplete: cross_suite_membership_unchecked)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw, sealer], [sealer])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall", "provenance.r5e.io/v2/Checkpoint"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof)
    w_ref, _ = bb.add_tool_call(gw, prof)
    s_ref = bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:gateway:0", [w_ref])
    legacy_chain = "evidence:sha256:" + hashlib.sha256(b"legacy-v2-sha256-deployment").hexdigest()
    legacy_root = "sha256:" + hashlib.sha256(b"legacy-v2-sha256-merkle-root").hexdigest()
    legacy_seal = "evidence:sha256:" + hashlib.sha256(b"legacy-v2-sha256-seal").hexdigest()
    cp_ref, _ = bb.add_record(
        "Checkpoint",
        {
            "crossSuiteCitations": [
                {
                    "chain": legacy_chain,
                    "root": legacy_root,
                    "seal": legacy_seal,
                    "stream": "urn:r5e:stream:legacy:app",
                    "suite": "r5e.suite/v2-sha256",
                    "treeSize": 42,
                }
            ],
            "seals": [s_ref],
        },
        [gw],
        "urn:r5e:stream:vectors:checkpoints",
        1,
        None,
        "2026-12-03T12:10:00Z",
        prof,
    )
    bb.checkpoints.append(cp_ref)
    register("valid-cross-suite-checkpoint-citation", "incomplete", "CNSA 2.0 Checkpoint carrying typed crossSuiteCitations to legacy sha256 head: signature/authority ok, old-tree membership explicitly incomplete (cross_suite_membership_unchecked).", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=1, must_have_findings=[(3, "cross_suite_citation", "incomplete", "cross_suite_membership_unchecked")])

    # 16. threshold-changed-same-roots-unsealed-ambiguous (incomplete: time_rests_on_the_signer)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_pqc2], 1, r_pqc, custodians=[("urn:r5e:person:alice", cust1)], extra_start_issuers=[r_pqc], cs_time="2026-12-03T09:59:00Z", dep_time="2026-12-03T10:00:00Z")
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": gw.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    rc_ref, _ = bb.add_record("RootsChanged", {"authorization": "quorum", "chain": dep_ref, "reason": "raise threshold 1->2", "replaces": dep_ref, "roots": [_root_entry(r_pqc), _root_entry(r_pqc2)], "signer": r_pqc.keyid, "signerKey": r_pqc.pub_obj(), "threshold": 2}, [r_pqc], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T12:00:00Z", start_prof, actor="urn:r5e:node:vectors")
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:alice", "custodianKey": cust1.keyid, "custodianPublicKey": cust1.pub_obj(), "root": r_pqc.keyid}, [r_pqc, cust1], "urn:r5e:stream:vectors:approval:1", 1, None, "2026-12-03T12:01:00Z", prof)
    bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:10:00Z")
    register("threshold-changed-same-roots-unsealed-ambiguous", "incomplete", "Threshold-only RootsChanged (1->2 at 12:00Z, identical roots): unsealed single-root L0 dated 11:00Z reports incomplete / time_rests_on_the_signer.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=2, must_have_findings=[(2, "authority", "incomplete", "time_rests_on_the_signer")])

    # 17. threshold-changed-same-roots-sealed-at-or-after-change (sealed at 12:00Z == E.capturedAt -> NOT < E)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_pqc2], 1, r_pqc, custodians=[("urn:r5e:person:alice", cust1)], extra_start_issuers=[r_pqc], extra_sealer_keys=[sealer], cs_time="2026-12-03T09:59:00Z", dep_time="2026-12-03T10:00:00Z")
    prof = std_work_profile(bb, [r_pqc, gw, sealer], [sealer])
    l0_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": gw.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": sealer.keyid}, [r_pqc, r_pqc2], "urn:r5e:stream:vectors:auth:sealer2", 1, None, "2026-12-03T12:02:00Z", prof)
    rc_ref, _ = bb.add_record("RootsChanged", {"authorization": "quorum", "chain": dep_ref, "reason": "raise threshold 1->2", "replaces": dep_ref, "roots": [_root_entry(r_pqc), _root_entry(r_pqc2)], "signer": r_pqc.keyid, "signerKey": r_pqc.pub_obj(), "threshold": 2}, [r_pqc], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T12:00:00Z", start_prof, actor="urn:r5e:node:vectors")
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:alice", "custodianKey": cust1.keyid, "custodianPublicKey": cust1.pub_obj(), "root": r_pqc.keyid}, [r_pqc, cust1], "urn:r5e:stream:vectors:approval:1", 1, None, "2026-12-03T12:01:00Z", prof)
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:auth:gw", [l0_gw], captured_at="2026-12-03T12:00:00Z")
    bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:10:00Z")
    register("threshold-changed-same-roots-sealed-at-or-after-change", "incomplete", "Threshold-only RootsChanged (1->2 at 12:00Z): single-root L0 sealed at 12:00Z (>= E.capturedAt, not strictly <) fails strict pre-change seal check -> time_rests_on_the_signer.", bb, trusted_chain=dep_ref, expect_failed=0, expect_incomplete=2, must_have_findings=[(2, "authority", "incomplete", "time_rests_on_the_signer")])

    # 18. threshold-changed-same-roots-post-change-rejected (L0 dated 12:30Z >= 12:00Z -> failed: ended)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_pqc2], 1, r_pqc, custodians=[("urn:r5e:person:alice", cust1)], extra_start_issuers=[r_pqc], cs_time="2026-12-03T09:59:00Z", dep_time="2026-12-03T10:00:00Z")
    prof = std_work_profile(bb, [r_pqc, gw])
    rc_ref, _ = bb.add_record("RootsChanged", {"authorization": "quorum", "chain": dep_ref, "reason": "raise threshold 1->2", "replaces": dep_ref, "roots": [_root_entry(r_pqc), _root_entry(r_pqc2)], "signer": r_pqc.keyid, "signerKey": r_pqc.pub_obj(), "threshold": 2}, [r_pqc], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T12:00:00Z", start_prof, actor="urn:r5e:node:vectors")
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:alice", "custodianKey": cust1.keyid, "custodianPublicKey": cust1.pub_obj(), "root": r_pqc.keyid}, [r_pqc, cust1], "urn:r5e:stream:vectors:approval:1", 1, None, "2026-12-03T12:01:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T10:00:00Z", "subject": gw.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T12:30:00Z", prof)
    bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:35:00Z")
    register("threshold-changed-same-roots-post-change-rejected", "negative", "Threshold-only RootsChanged (1->2 at 12:00Z): single-root L0 dated 12:30Z (>= E.capturedAt) fails authority with ended.", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "ended")])

    # =======================================================================
    # GROUP C: OPERATOR BACKDATED REVOCATION (e < s) (1 case)
    # =======================================================================

    # 19. operator-revokes-gateway-sealer-under-root-stays-qualifying-backdated (e < s)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, op, gw, sealer], [sealer])
    l0_op, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": True, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": op.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:op", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof)
    l1_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": l0_op, "subject": gw.keyid}, [op], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:10:00Z", prof)
    w_ref, _ = bb.add_tool_call(gw, prof, captured_at="2026-12-03T12:00:00Z")
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:gateway:0", [w_ref], captured_at="2026-12-03T12:05:00Z", add_proof_indices=[0])
    bb.add_record("Revocation", {"reason": "compromised operator backdated revocation", "target": l1_gw}, [op], "urn:r5e:stream:vectors:auth:rev", 1, None, "2026-12-03T11:55:00Z", prof)
    register("operator-revokes-gateway-sealer-under-root-stays-qualifying-backdated", "negative", "Compromised operator O backdates revocation of O->G to e=11:55Z < s=12:05Z: W authority fails (ended), while root-endorsed sealer S stays qualifying and epoch/membership stay ok.", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "ended"), (3, "epoch", "ok", "ok"), (3, "membership", "ok", "ok")])

    # =======================================================================
    # GROUP D: R1 UNIFORM QUORUM NEGATIVE VECTORS (6 cases)
    # =======================================================================

    # 20. r1-l0-under-threshold-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("r1-l0-under-threshold-rejected", "negative", "Parentless Endorsement L0 signed by only 1 root under threshold 2 fails R1 quorum (quorum_not_met).", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "quorum_not_met")])

    # 21. r1-l0-stray-non-member-cosigner-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw, stray], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("r1-l0-stray-non-member-cosigner-rejected", "negative", "Parentless Endorsement L0 carrying valid root quorum PLUS a stray non-member co-signer fails R1 strict membership (no_standing).", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "no_standing")])

    # 22. r1-direct-root-revocation-solo-root-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw, sealer], [sealer])
    l0_s, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    w_ref, _ = bb.add_tool_call(gw, prof)
    bb.add_epoch_seal(sealer, prof, "urn:r5e:stream:vectors:gateway:0", [w_ref])
    # Single compromised cloud root tries to backdate-revoke sealer L0 alone -> REJECTED!
    bb.add_record("Revocation", {"reason": "solo root attempt", "target": l0_s}, [r_pqc], "urn:r5e:stream:vectors:auth:rev", 1, None, "2026-12-03T11:01:00Z", prof)
    register("r1-direct-root-revocation-solo-root-rejected", "negative", "Solo ML-DSA-87 root attempting to revoke sealer L0 under threshold 2 fails R1 quorum (quorum_not_met) and does NOT end sealer standing.", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "quorum_not_met"), (3, "epoch", "ok", "ok")])

    # 23. r1-direct-root-revocation-stray-cosigner-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    l0_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    bb.add_record("Revocation", {"reason": "stray co-signer", "target": l0_gw}, [r_pqc, r_hw, stray], "urn:r5e:stream:vectors:auth:rev", 1, None, "2026-12-03T11:01:00Z", prof)
    register("r1-direct-root-revocation-stray-cosigner-rejected", "negative", "Direct root-signed Revocation carrying a stray non-member co-signer fails R1 strict membership (no_standing) and does not revoke target.", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "no_standing")])

    # 24. r1-delegated-revocation-extra-cosigner-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, op, gw])
    l0_op, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": True, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": op.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:op", 1, None, "2026-12-03T11:00:00Z", prof)
    l1_gw, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": l0_op, "subject": gw.keyid}, [op], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:10:00Z", prof)
    bb.add_tool_call(gw, prof)
    bb.add_record("Revocation", {"reason": "delegated with stray co-signer", "target": l1_gw}, [op, stray], "urn:r5e:stream:vectors:auth:rev", 1, None, "2026-12-03T11:15:00Z", prof)
    register("r1-delegated-revocation-extra-cosigner-rejected", "negative", "Delegated non-root Revocation carrying >1 signature is rejected (no_standing) and does not revoke target.", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "no_standing")])

    # 25. r1-l0-non-root-issuer-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [nonroot, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [nonroot], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    register("r1-l0-non-root-issuer-rejected", "negative", "Parentless Endorsement L0 issued by non-root key fails with no_standing.", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "authority", "failed", "no_standing")])

    # =======================================================================
    # GROUP E: SUITE, PQ QUORUM, CLAIMEDBY, THRESHOLD BOUNDS (10 cases)
    # =======================================================================

    # 26. missing-suite-revision (stripped suite + uncarried non-base ChainStarted schemaRef)
    bb = BundleBuilder(base_idx)
    uncarried_cs_def = bytes_ref_sha384(b"uncarried-custom-chainstarted-def-without-suite")
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc, include_suite=False, cs_schema_override=uncarried_cs_def, add_pub=False)
    register("missing-suite-revision", "negative", "ChainStarted with missing suite field and uncarried non-base schemaRef: fails closed at Layer 1 suite (missing_suite_revision), Layer 2 body (core_definition_mismatch), and Layer 2 start (invalid_start_record).", bb, trusted_chain=dep_ref, expect_incomplete=None, must_have_findings=[(1, "suite", "failed", "missing_suite_revision"), (2, "body", "failed", "core_definition_mismatch"), (2, "start", "failed", "invalid_start_record")])

    # 27. missing-suite-revision-base-def (stripped suite under base ChainStarted definition)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc, include_suite=False)
    register("missing-suite-revision-base-def", "negative", "ChainStarted referencing base definition with missing suite field fails Layer 1 suite (missing_suite_revision), Layer 2 body, and Layer 2 start.", bb, trusted_chain=dep_ref, expect_incomplete=0, must_have_findings=[(1, "suite", "failed", "missing_suite_revision"), (2, "body", "failed", "body_does_not_match_definition"), (2, "start", "failed", "invalid_start_record")])

    # 28. unsupported-suite-revision
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc, suite_val="r5e.suite/legacy-sha256-v0")
    register("unsupported-suite-revision", "negative", "ChainStarted declaring unrecognized suite revision fails deterministically at Layer 1 with unsupported_suite_revision (no silent fallback).", bb, trusted_chain=dep_ref, expect_incomplete=0, must_have_findings=[(1, "suite", "failed", "unsupported_suite_revision"), (2, "start", "failed", "invalid_start_record")])

    # 29. deployment-claimedby-es384-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_hw)
    register("deployment-claimedby-es384-rejected", "negative", "Deployment whose claimedBy (Signer 2) is an ES384 root is rejected (algorithm_not_allowed_for_role); zero ES384-claimed genesis.", bb, trusted_chain=dep_ref, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role"), (2, "body", "failed", "algorithm_not_allowed_for_role"), (2, "start", "failed", "invalid_start_record")])

    # 30. insufficient-pq-root-quorum-deployment (n_es384 = 1 >= threshold = 1)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 1, r_pqc)
    register("insufficient-pq-root-quorum-deployment", "negative", "Deployment with [ml-dsa-87, es384] and threshold 1 violates n_es384 < threshold (insufficient_pq_root_quorum).", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "start", "failed", "insufficient_pq_root_quorum")])

    # 31. insufficient-pq-root-quorum-roots-changed-quorum
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc, custodians=[("urn:r5e:person:alice", cust1), ("urn:r5e:person:bob", cust2)], extra_start_issuers=[r_pqc])
    rc_ref, _ = bb.add_record("RootsChanged", {"authorization": "quorum", "chain": dep_ref, "reason": "bad successor set", "replaces": dep_ref, "roots": [_root_entry(r_pqc2, "hsm"), _root_entry(r_hw, "hardware"), _root_entry(r_hw2, "hardware")], "signer": r_pqc.keyid, "signerKey": r_pqc.pub_obj(), "threshold": 2}, [r_pqc], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T10:30:00Z", start_prof, actor="urn:r5e:node:vectors")
    prof = std_work_profile(bb, [r_pqc, r_hw])
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:alice", "custodianKey": cust1.keyid, "custodianPublicKey": cust1.pub_obj(), "root": r_pqc.keyid}, [r_pqc, cust1], "urn:r5e:stream:vectors:approval:1", 1, None, "2026-12-03T10:31:00Z", prof)
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:bob", "custodianKey": cust2.keyid, "custodianPublicKey": cust2.pub_obj(), "root": r_hw.keyid}, [r_hw, cust2], "urn:r5e:stream:vectors:approval:2", 1, None, "2026-12-03T10:32:00Z", prof)
    register("insufficient-pq-root-quorum-roots-changed-quorum", "negative", "Quorum RootsChanged rotating into 2 ES384 + 1 ML-DSA-87 roots at threshold 2 (n_es384 >= threshold) fails with insufficient_pq_root_quorum.", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "start", "failed", "insufficient_pq_root_quorum")])

    # 32. insufficient-pq-root-quorum-roots-changed-recovery
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc, recovery_keys=[rec1], extra_start_issuers=[rec1])
    bb.add_record("RootsChanged", {"authorization": "recovery", "chain": dep_ref, "reason": "bad recovery successor set", "replaces": dep_ref, "roots": [_root_entry(r_hw2, "hardware")], "signer": rec1.keyid, "signerKey": rec1.pub_obj(), "threshold": 1}, [rec1], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T10:30:00Z", start_prof, actor="urn:r5e:node:vectors")
    register("insufficient-pq-root-quorum-roots-changed-recovery", "negative", "Recovery RootsChanged rotating into ES384-only root set (n_es384 = 1 >= threshold = 1) fails with insufficient_pq_root_quorum.", bb, trusted_chain=dep_ref, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "start", "failed", "insufficient_pq_root_quorum")])

    # 33. threshold-below-minimum-rejected (threshold = 0)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 0, r_pqc)
    register("threshold-below-minimum-rejected", "negative", "Deployment with threshold 0 (< 1) fails definition bounds and start validation.", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "body", "failed", "body_does_not_match_definition"), (2, "start", "failed", "invalid_start_record")])

    # 34. threshold-exceeds-envelope-cap (17 ml-dsa-87 roots, threshold = 17 > 16)
    bb = BundleBuilder(base_idx)
    seventeen_roots = [kp.mldsa(f"cap-root-{i}") for i in range(17)]
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, seventeen_roots, 17, seventeen_roots[0])
    register("threshold-exceeds-envelope-cap", "negative", "Deployment with 17 ML-DSA-87 roots and threshold 17 (> 16 DSSE envelope cap) fails definition maximum: 16 and start validation.", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "body", "failed", "body_does_not_match_definition"), (2, "start", "failed", "invalid_start_record")])

    # 35. trusted-chain-pinned-root-mismatch-rejected (Ruling 2: trustedChain + mismatched trustedRoots)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_tool_call(gw, prof)
    register("trusted-chain-pinned-root-mismatch-rejected", "negative", "Combined trustedChain + trustedRoots pin where pinned root is absent from authenticated chain head root set fails start (pinned_root_not_in_chain), omits report.start, and grants zero authority (no_standing).", bb, trusted_chain=dep_ref, trusted_roots=[nonroot.keyid], expect_failed=3, expect_incomplete=0, must_have_findings=[(2, "start", "failed", "pinned_root_not_in_chain"), (2, "authority", "failed", "no_standing")])

    # =======================================================================
    # GROUP F: DROPPED & WRONG-ROLE ALGORITHMS (14 cases)
    # =======================================================================

    # 36. dropped-algorithm-ed25519-rejected
    ed_k = kp.ed25519("dropped-ed")
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [ed_k])
    bb.add_tool_call(ed_k, prof)
    register("dropped-algorithm-ed25519-rejected", "negative", "Ed25519 signature rejected under r5e.suite/cnsa2-v1 with Layer 1 unsupported_algorithm.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "unsupported_algorithm")])

    # 37. dropped-algorithm-es256-rejected
    p256_k = kp.es256("dropped-es256")
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [p256_k])
    bb.add_tool_call(p256_k, prof)
    register("dropped-algorithm-es256-rejected", "negative", "ES256 (P-256) signature rejected under r5e.suite/cnsa2-v1 with Layer 1 unsupported_algorithm.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "unsupported_algorithm")])

    # 38. wrong-role-es384-bootstrap-key
    es_boot = kp.es384("wrong-boot")
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, es_boot, [r_pqc], 1, r_pqc)
    register("wrong-role-es384-bootstrap-key", "negative", "ChainStarted and Deployment using ES384 as bootstrapKey fail with algorithm_not_allowed_for_role.", bb, trusted_chain=dep_ref, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role"), (2, "body", "failed", "algorithm_not_allowed_for_role")])

    # 39. wrong-role-es384-custodian-key
    es_cust = kp.es384("wrong-cust")
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc, custodians=[("urn:r5e:person:alice", es_cust)])
    register("wrong-role-es384-custodian-key", "negative", "Deployment listing an ES384 key in custodians[*].key fails with algorithm_not_allowed_for_role.", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "body", "failed", "algorithm_not_allowed_for_role"), (2, "start", "failed", "invalid_start_record")])

    # 40. wrong-role-es384-recovery-key
    es_rec = kp.es384("wrong-rec")
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc, recovery_keys=[es_rec])
    register("wrong-role-es384-recovery-key", "negative", "Deployment listing an ES384 key in recoveryKeys fails with algorithm_not_allowed_for_role.", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "body", "failed", "algorithm_not_allowed_for_role"), (2, "start", "failed", "invalid_start_record")])

    # 41. wrong-role-es384-endorsement-subject
    es_subj = kp.es384("wrong-subj")
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc)
    prof = std_work_profile(bb, [r_pqc])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": es_subj.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof)
    register("wrong-role-es384-endorsement-subject", "negative", "Endorsement naming an ES384 key as body.subject fails Layer 2 body with algorithm_not_allowed_for_role.", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(2, "body", "failed", "algorithm_not_allowed_for_role")])

    # 42. wrong-role-es384-delegated-endorsement
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc)
    prof = std_work_profile(bb, [r_pqc, es_subj])
    l0_p, _ = bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": True, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": op.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:op", 1, None, "2026-12-03T11:00:00Z", prof)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": l0_p, "subject": gw.keyid}, [es_subj], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:10:00Z", prof)
    register("wrong-role-es384-delegated-endorsement", "negative", "Delegated Endorsement (with parent) signed by ES384 fails Layer 1 signature with algorithm_not_allowed_for_role.", bb, trusted_chain=dep_ref, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role")])

    # 43. wrong-role-es384-badge-issuer
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [es_subj, worker])
    dummy_parent = evidence_ref_sha384(b"parent-endorsement")
    bb.add_record("Badge", {"holder": "workload", "kinds": ["provenance.r5e.io/v2/ToolCall"], "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": dummy_parent, "subject": worker.keyid, "subjectKey": worker.pub_obj()}, [es_subj, worker], "urn:r5e:stream:vectors:auth:badge", 1, None, "2026-12-03T11:30:00Z", prof)
    register("wrong-role-es384-badge-issuer", "negative", "Badge issued (Signer 1) by ES384 fails Layer 1 signature with algorithm_not_allowed_for_role.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role")])

    # 44. wrong-role-es384-badge-subject
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [gw, es_subj])
    bb.add_record("Badge", {"holder": "workload", "kinds": ["provenance.r5e.io/v2/ToolCall"], "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "parent": dummy_parent, "subject": es_subj.keyid, "subjectKey": es_subj.pub_obj()}, [gw, es_subj], "urn:r5e:stream:vectors:auth:badge", 1, None, "2026-12-03T11:30:00Z", prof)
    register("wrong-role-es384-badge-subject", "negative", "Badge with ES384 subject (Signer 2 / subjectKey) fails Layer 1 signature and Layer 2 body with algorithm_not_allowed_for_role.", bb, expect_failed=2, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role"), (2, "body", "failed", "algorithm_not_allowed_for_role")])

    # 45. wrong-role-es384-epoch-seal
    es_sealer = kp.es384("wrong-sealer")
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [gw, es_sealer], [es_sealer])
    w_ref, _ = bb.add_tool_call(gw, prof)
    bb.add_epoch_seal(es_sealer, prof, "urn:r5e:stream:vectors:gateway:0", [w_ref])
    register("wrong-role-es384-epoch-seal", "negative", "EpochSeal signed by ES384 fails Layer 1 signature with algorithm_not_allowed_for_role.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role")])

    # 46. wrong-role-es384-definition-published
    es_pub = kp.es384("wrong-pub")
    bb = BundleBuilder(base_idx)
    bb.add_publication(es_pub)
    register("wrong-role-es384-definition-published", "negative", "DefinitionPublished signed by ES384 fails Layer 1 signature with algorithm_not_allowed_for_role.", bb, trusted_publishers=[es_pub.keyid], must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role")])

    # 47. wrong-role-es384-workload-record
    es_gw = kp.es384("wrong-gw")
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [es_gw])
    bb.add_tool_call(es_gw, prof)
    register("wrong-role-es384-workload-record", "negative", "Workload ToolCall signed by ES384 fails Layer 1 signature with algorithm_not_allowed_for_role.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role")])

    # 48. wrong-role-es384-root-change-approval-custodian
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc, custodians=[("urn:r5e:person:alice", cust1), ("urn:r5e:person:bob", cust2)], extra_start_issuers=[r_pqc])
    rc_ref, _ = bb.add_record("RootsChanged", {"authorization": "quorum", "chain": dep_ref, "reason": "rotate", "replaces": dep_ref, "roots": [_root_entry(r_pqc2, "hsm"), _root_entry(r_hw2, "hardware")], "signer": r_pqc.keyid, "signerKey": r_pqc.pub_obj(), "threshold": 2}, [r_pqc], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T10:30:00Z", start_prof, actor="urn:r5e:node:vectors")
    prof = std_work_profile(bb, [r_pqc, r_hw])
    bb.add_record("RootChangeApproval", {"change": rc_ref, "custodian": "urn:r5e:person:alice", "custodianKey": es_cust.keyid, "custodianPublicKey": es_cust.pub_obj(), "root": r_pqc.keyid}, [r_pqc, es_cust], "urn:r5e:stream:vectors:approval:1", 1, None, "2026-12-03T10:31:00Z", prof)
    register("wrong-role-es384-root-change-approval-custodian", "negative", "RootChangeApproval with ES384 custodianKey (Signer 2) fails with algorithm_not_allowed_for_role.", bb, trusted_chain=dep_ref, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role"), (2, "body", "failed", "algorithm_not_allowed_for_role"), (2, "start", "failed", "invalid_root_change_approval")])

    # 49. wrong-role-es384-recovery-signer
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, start_prof = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc, recovery_keys=[rec1], extra_start_issuers=[es_rec])
    bb.add_record("RootsChanged", {"authorization": "recovery", "chain": dep_ref, "reason": "bad recovery alg", "replaces": dep_ref, "roots": [_root_entry(r_pqc2, "hsm")], "signer": es_rec.keyid, "signerKey": es_rec.pub_obj(), "threshold": 1}, [es_rec], "urn:r5e:stream:vectors:start", 3, dep_ref, "2026-12-03T10:30:00Z", start_prof, actor="urn:r5e:node:vectors")
    register("wrong-role-es384-recovery-signer", "negative", "Recovery RootsChanged signed by ES384 fails Layer 1 signature and Layer 2 body with algorithm_not_allowed_for_role.", bb, trusted_chain=dep_ref, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "algorithm_not_allowed_for_role"), (2, "body", "failed", "algorithm_not_allowed_for_role"), (2, "start", "failed", "invalid_start_record")])

    # =======================================================================
    # GROUP G: LOCALLY GENERATED FIPS 204 ML-DSA-87 STRUCTURAL/BOUNDARY NEGATIVES
    #          + ES384/SHA-384/EXTENSION NEGATIVES (16 cases)
    # Note: Verbatim upstream NIST ACVP ML-DSA-87 sigVer vectors live separately
    # in vectors/nist-acvp-ml-dsa-87-sigver.json with exact upstream provenance.
    # =======================================================================

    def add_fips204_neg_case(name: str, desc: str, mutator: Any, ctx_override: bytes = b"") -> None:
        bb_a = BundleBuilder(base_idx)
        bb_a.add_publication(pub)
        p_a = std_work_profile(bb_a, [gw])
        bb_a.add_tool_call(gw, p_a, cmd=f"fips204:{name}", sig_mutator=mutator, ctx_override=ctx_override)
        register(name, "fips204_negative", desc, bb_a, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "bad_signature")])

    # 50. z-bound violation (+(gamma1 - beta) = +524168)
    def mut_z_pos(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        dec = sig_decode(sig)
        assert dec is not None
        ct, z, h = dec
        z[0][0] = GAMMA1 - BETA  # exact FIPS 204 forbidden boundary (+524168)
        out = sig_encode(ct, z, h)
        assert len(out) == 4627
        return out

    add_fips204_neg_case("mldsa87-fips204-z-bound-violation", "Locally generated FIPS 204 ML-DSA-87 structural negative: z[0][0] mutated to exact forbidden boundary +(gamma1 - beta) = +524168.", mut_z_pos)

    # 51. z-bound negative boundary (-(gamma1 - beta) = -524168)
    def mut_z_neg(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        dec = sig_decode(sig)
        assert dec is not None
        ct, z, h = dec
        z[0][1] = -(GAMMA1 - BETA)  # exact negative boundary (-524168)
        out = sig_encode(ct, z, h)
        assert len(out) == 4627
        return out

    add_fips204_neg_case("mldsa87-fips204-z-bound-negative-boundary", "Locally generated FIPS 204 ML-DSA-87 structural negative: z[0][1] mutated to exact forbidden negative boundary -(gamma1 - beta) = -524168.", mut_z_neg)

    # 52. hint weight exceeds omega (y[omega + K - 1] = 76 > 75)
    def mut_hint_weight(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        b = bytearray(sig)
        b[-1] = OMEGA + 1
        return bytes(b)

    add_fips204_neg_case("mldsa87-fips204-hint-weight-exceeds-omega", "Locally generated FIPS 204 ML-DSA-87 structural negative: hint offset table final count set to 76 > omega (75).", mut_hint_weight)

    # 53. hint indices unsorted (swap two indices within one polynomial)
    def mut_hint_unsorted(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        b = bytearray(sig)
        h_off = CTILDE_BYTES + L * 640
        # Find a polynomial with >= 2 hint indices
        prev = 0
        for i in range(K):
            lim = b[h_off + OMEGA + i]
            if lim - prev >= 2:
                b[h_off + prev], b[h_off + prev + 1] = b[h_off + prev + 1], b[h_off + prev]
                return bytes(b)
            prev = lim
        raise AssertionError("No polynomial with >=2 hints found")

    add_fips204_neg_case("mldsa87-fips204-hint-unsorted-indices", "Locally generated FIPS 204 ML-DSA-87 structural negative: hint indices within a polynomial are not strictly increasing (swapped).", mut_hint_unsorted)

    # 54. hint duplicate index (set y[prev+1] == y[prev])
    def mut_hint_dup(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        b = bytearray(sig)
        h_off = CTILDE_BYTES + L * 640
        prev = 0
        for i in range(K):
            lim = b[h_off + OMEGA + i]
            if lim - prev >= 2:
                b[h_off + prev + 1] = b[h_off + prev]
                return bytes(b)
            prev = lim
        raise AssertionError("No polynomial with >=2 hints found")

    add_fips204_neg_case("mldsa87-fips204-hint-duplicate-index", "Locally generated FIPS 204 ML-DSA-87 structural negative: duplicate hint index within a polynomial violates FIPS 204 Algorithm 21.", mut_hint_dup)

    # 55. hint non-zero trailing padding
    def mut_hint_padding(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        b = bytearray(sig)
        h_off = CTILDE_BYTES + L * 640
        used = b[h_off + OMEGA + K - 1]
        assert used < OMEGA
        b[h_off + used] = 0x01
        return bytes(b)

    add_fips204_neg_case("mldsa87-fips204-hint-nonzero-padding", "Locally generated FIPS 204 ML-DSA-87 structural negative: non-zero byte in unused hint padding region violates FIPS 204 Algorithm 21.", mut_hint_padding)

    # 56. hint non-monotonic cumulative offset table
    def mut_hint_nonmono(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        b = bytearray(sig)
        h_off = CTILDE_BYTES + L * 640
        for i in range(K - 1):
            if b[h_off + OMEGA + i] > 0:
                b[h_off + OMEGA + i + 1] = b[h_off + OMEGA + i] - 1
                return bytes(b)
        raise AssertionError("No non-zero hint offset found")

    add_fips204_neg_case("mldsa87-fips204-hint-nonmonotonic-offsets", "Locally generated FIPS 204 ML-DSA-87 structural negative: decreasing cumulative hint offset table violates FIPS 204 Algorithm 21.", mut_hint_nonmono)

    # 57. truncated signature (4626 bytes)
    add_fips204_neg_case("mldsa87-fips204-truncated-signature", "Locally generated FIPS 204 ML-DSA-87 boundary negative: truncated signature (4,626 bytes != 4,627).", lambda sig, _p, _s: sig[:-1])

    # 58. oversized signature (4628 bytes)
    add_fips204_neg_case("mldsa87-fips204-oversized-signature", "Locally generated FIPS 204 ML-DSA-87 boundary negative: oversized signature (4,628 bytes != 4,627).", lambda sig, _p, _s: sig + b"\x00")

    # 59. non-empty ctx mismatch
    add_fips204_neg_case("mldsa87-fips204-non-empty-ctx-mismatch", "Locally generated FIPS 204 ML-DSA-87 boundary negative: valid FIPS 204 signature computed with non-empty ctx rejected under required empty ctx.", None, ctx_override=b"non-empty-ctx")

    # 60. corrupted c_tilde
    def mut_ctilde(sig: bytes, _pae: bytes, _sk: Any) -> bytes:
        b = bytearray(sig)
        b[0] ^= 0x01
        return bytes(b)

    add_fips204_neg_case("mldsa87-fips204-corrupted-c-tilde", "Locally generated FIPS 204 ML-DSA-87 structural negative: 1-bit flip in commitment hash c_tilde.", mut_ctilde)

    # 61. wrong-length pubkey (2591 bytes -> key_mismatch)
    class BadLenMlDsaKey:
        def __init__(self, base_key: MlDsa87Key):
            self._base = base_key
            self.pk = base_key.pk[:-1]  # 2591 bytes!
            self.algorithm = "ml-dsa-87"
            self.keyid = keyid_sha384("ml-dsa-87", self.pk)

        def sign(self, msg: bytes, **_kw: Any) -> bytes:
            return self._base.sign(msg)

        def key_obj(self) -> dict[str, str]:
            return {"algorithm": self.algorithm, "bytes": b64(self.pk), "keyid": self.keyid}

    bad_pk_key = BadLenMlDsaKey(gw)
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [bad_pk_key])
    bb.add_tool_call(bad_pk_key, prof, cmd="fips204:wrong-pk-len")
    register("mldsa87-fips204-wrong-length-pubkey", "fips204_negative", "Locally generated FIPS 204 ML-DSA-87 boundary negative: truncated public key (2,591 bytes != 2,592) fails Layer 1 signature with key_mismatch.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "key_mismatch")])

    # 62. tampered payload with recomputed ref (original signature over pre-tamper payload -> bad_signature)
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    prof = std_work_profile(bb, [gw])
    def mut_wrong_msg(_sig: bytes, _pae: bytes, sk: MlDsa87Key) -> bytes:
        return sk.sign(b"DSSEv1 46 application/vnd.r5e.provenance-evidence+json;v=2 2 {}")
    bb.add_tool_call(gw, prof, cmd="tampered", sig_mutator=mut_wrong_msg)
    register("mldsa87-tampered-payload-bad-signature", "fips204_negative", "Locally generated FIPS 204 ML-DSA-87 negative: signature computed over a different payload fails verification (bad_signature).", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "bad_signature")])

    # 65. cross-suite-citations-foreign-hash-rejected-on-extension-kind
    ext_kind_path = "example.com/v1/AuditLink"
    ext_def = {
        "conformsTo": [],
        "description": "Custom extension kind declaring a crossSuiteCitations field to verify foreign-hash exemptions remain strictly scoped to provenance.r5e.io/v2/Checkpoint.",
        "format": "r5e.kind-definition/v1",
        "kind": ext_kind_path,
        "naming": {"mode": "content"},
        "requiresAuthority": False,
        "schema": {
            "additionalProperties": False,
            "nonEmpty": ["crossSuiteCitations"],
            "properties": {
                "crossSuiteCitations": {
                    "items": {
                        "additionalProperties": False,
                        "properties": {
                            "chain": {"pattern": "^evidence:[a-z0-9-]+:[0-9a-f]+$", "type": "string"},
                            "root": {"pattern": "^[a-z0-9-]+:[0-9a-f]+$", "type": "string"},
                            "stream": {"pattern": "^[A-Za-z][A-Za-z0-9+.-]*:[^\\s]+$", "type": "string"},
                            "suite": {"pattern": "^[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9-]*$", "type": "string"},
                            "treeSize": {"minimum": 1, "type": "integer"},
                        },
                        "required": ["suite", "chain", "stream", "treeSize", "root"],
                        "type": "object",
                    },
                    "type": "array",
                    "unique": True,
                }
            },
            "required": ["crossSuiteCitations"],
        },
        "signatures": 1,
        "substrate": "event",
    }
    bb = BundleBuilder(base_idx)
    ext_def_ref = bb.add_json_blob(ext_def)
    bb.add_publication(pub, extra_defs={ext_kind_path: ext_def_ref})
    ext_prof = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:gateway:"],
                "issuerKeys": [gw.keyid],
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={ext_kind_path: ext_def_ref},
    )
    bb.add_record(
        kind="AuditLink",
        api_version="example.com/v1",
        body={
            "crossSuiteCitations": [
                {
                    "chain": legacy_chain,
                    "root": legacy_root,
                    "stream": "urn:r5e:stream:legacy:app",
                    "suite": "r5e.suite/v2-sha256",
                    "treeSize": 42,
                }
            ]
        },
        signers=[gw],
        stream="urn:r5e:stream:vectors:audit-link",
        seq=1,
        previous=None,
        captured_at="2026-12-03T12:15:00Z",
        profile_ref=ext_prof,
        schema_ref_override=ext_def_ref,
    )
    register("cross-suite-citations-foreign-hash-rejected-on-extension-kind", "negative", "Custom DefinitionPublished extension kind (example.com/v1/AuditLink) declaring crossSuiteCitations with a legacy sha256 ref fails body_does_not_match_definition; foreign-hash exemption applies strictly to top-level provenance.r5e.io/v2/Checkpoint.body.crossSuiteCitations[*].", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(2, "body", "failed", "body_does_not_match_definition")])

    # 63. es384-root-high-s-signature-rejected
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    prof = std_work_profile(bb, [r_pqc, gw])
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc, r_hw], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof, high_s_indices={1})
    register("es384-root-high-s-signature-rejected", "negative", "ES384 root co-signature with high-S (s > floor(n/2)) fails Layer 1 bad_signature and causes L0 quorum_not_met.", bb, trusted_chain=dep_ref, expect_failed=2, expect_incomplete=0, must_have_findings=[(1, "signature", "failed", "bad_signature"), (2, "authority", "failed", "quorum_not_met")])

    # 64. legacy-sha256-ref-rejected-in-cnsa2 (no silent SHA-256 fallback)
    legacy_ed = kp.ed25519("legacy-ed", sha256_kid=True)
    bb = BundleBuilder(base_idx)
    legacy_raw = b'{"command":"legacy"}'
    legacy_blob_ref = "bytes:sha256:" + hashlib.sha256(legacy_raw).hexdigest()
    bb.add_blob(legacy_raw, "application/json", ref_override=legacy_blob_ref)
    legacy_prof_ref = "bytes:sha256:" + hashlib.sha256(b"legacy-profile").hexdigest()
    legacy_schema_ref = "bytes:sha256:" + hashlib.sha256(b"legacy-schema").hexdigest()
    legacy_payload = {
        "actor": "urn:r5e:gateway:vectors",
        "apiVersion": "provenance.r5e.io/v2",
        "body": {"contentRef": legacy_blob_ref, "mediaType": "application/json", "size": len(legacy_raw), "tool": "Bash"},
        "capturedAt": "2026-12-03T12:00:00Z",
        "issuer": legacy_ed.keyid,
        "kind": "ToolCall",
        "previous": None,
        "profileRef": legacy_prof_ref,
        "schemaRef": legacy_schema_ref,
        "seq": 1,
        "session": "urn:r5e:session:vectors:legacy",
        "stream": "urn:r5e:stream:vectors:gateway:0",
    }
    lp_bytes = encode_canonical_json(legacy_payload)
    legacy_rec_ref = "evidence:sha256:" + hashlib.sha256(lp_bytes).hexdigest()
    bb.records.append(
        {
            "envelope": {
                "payload": b64(lp_bytes),
                "payloadType": DSSE_PAYLOAD_TYPE_V2,
                "signatures": [{"keyid": legacy_ed.keyid, "sig": b64(legacy_ed.sign(dsse_pae(DSSE_PAYLOAD_TYPE_V2, lp_bytes)))}],
            },
            "ref": legacy_rec_ref,
        }
    )
    register("legacy-sha256-ref-rejected-in-cnsa2", "negative", "Legacy SHA-256 record and blob fed to default r5e.suite/cnsa2-v1 verifier fail identity (payload_hashes_to_another_reference) and content_hash (bytes_do_not_match_reference); zero silent legacy fallback.", bb, expect_failed=2, expect_incomplete=0, must_have_findings=[(1, "identity", "failed", "payload_hashes_to_another_reference"), (2, "content_hash", "failed", "bytes_do_not_match_reference")])

    # 66. start-custom-def-roots-changed-missing-replaces
    custom_rc_def = json.loads(json.dumps(base_defs[base_idx["provenance.r5e.io/v2/RootsChanged"]]))
    custom_rc_def["schema"]["required"] = [f for f in custom_rc_def["schema"]["required"] if f != "replaces"]
    bb = BundleBuilder(base_idx)
    custom_rc_def_ref = bb.add_json_blob(custom_rc_def)
    _, _, dep_ref, _ = _setup_genesis(
        bb,
        pub,
        boot,
        [r_pqc],
        1,
        r_pqc,
        custodians=[("urn:r5e:person:alice", cust1)],
        extra_start_issuers=[r_pqc],
    )
    rc_custom_prof = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:node:", "urn:r5e:gateway:"],
                "issuerKeys": sorted([boot.keyid, r_pqc.keyid]),
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={"provenance.r5e.io/v2/RootsChanged": custom_rc_def_ref},
    )
    rc_missing_ref, _ = bb.add_record(
        "RootsChanged",
        {
            "authorization": "quorum",
            "chain": dep_ref,
            "roots": [_root_entry(r_pqc2, "hsm")],
            "signer": r_pqc.keyid,
            "signerKey": r_pqc.pub_obj(),
            "threshold": 1,
        },
        [r_pqc],
        "urn:r5e:stream:vectors:start",
        3,
        dep_ref,
        "2026-12-03T10:30:00Z",
        rc_custom_prof,
        actor="urn:r5e:node:vectors",
        schema_ref_override=custom_rc_def_ref,
    )
    prof_app = std_work_profile(bb, [r_pqc, cust1])
    bb.add_record(
        "RootChangeApproval",
        {
            "change": rc_missing_ref,
            "custodian": "urn:r5e:person:alice",
            "custodianKey": cust1.keyid,
            "custodianPublicKey": cust1.pub_obj(),
            "root": r_pqc.keyid,
        },
        [r_pqc, cust1],
        "urn:r5e:stream:vectors:approval:1",
        1,
        None,
        "2026-12-03T10:31:00Z",
        prof_app,
    )
    register(
        "start-custom-def-roots-changed-missing-replaces",
        "negative",
        "Crafted bundle carrying a custom RootsChanged definition that drops 'replaces' from required + RootsChanged missing 'replaces' + off-stream RootChangeApproval must fail closed (core_definition_mismatch, invalid_start_record, approval_not_for_quorum_change) with zero panic.",
        bb,
        trusted_chain=dep_ref,
        expect_failed=4,
        expect_incomplete=0,
        must_have_findings=[
            (2, "body", "failed", "core_definition_mismatch"),
            (2, "start", "failed", "invalid_start_record"),
            (2, "start", "failed", "approval_not_for_quorum_change"),
        ],
    )

    # 67. mldsa87-fips204-z-bound-discriminating
    def mut_discriminating_z_bound(_sig: bytes, pae: bytes, sk: MlDsa87Key) -> bytes:
        bad_sig = sk.sign_discriminating_z_bound(pae)
        assert not mldsa87_verify(sk.pk, pae, bad_sig), "Strict FIPS 204 verifier MUST reject discriminating z-bound sig"
        assert mldsa87_verify_lax_no_z_bound(sk.pk, pae, bad_sig), "Lax verifier skipping z-bound MUST match c_tilde bit-for-bit"
        return bad_sig

    add_fips204_neg_case(
        "mldsa87-fips204-z-bound-discriminating",
        "Mathematically consistent FIPS 204 ML-DSA-87 signature whose ONLY defect is ||z||_inf >= gamma1 - beta: c_tilde' == c_tilde holds bit-for-bit with valid hint weight and lossless 20-bit z packing, so a verifier omitting the z-norm check would falsely accept it.",
        mut_discriminating_z_bound,
    )

    # 68-74. Top-level export array suite-hash enforcement (§3 -> malformed_bundle)
    legacy_ev_ref = "evidence:sha256:" + "ab" * 32
    legacy_bytes_ref = "bytes:sha256:" + "cd" * 32
    legacy_dig = "sha256:" + "ef" * 32
    legacy_kid_256 = "key:ml-dsa-87:sha256:" + "11" * 32

    def make_minimal_bundle() -> tuple[BundleBuilder, str]:
        b_min = BundleBuilder(base_idx)
        b_min.add_publication(pub)
        p_min = std_work_profile(b_min, [gw])
        rec_ref, _ = b_min.add_tool_call(gw, p_min)
        return b_min, rec_ref

    # 68. export-foreign-hash-seals-rejected
    bb, _ = make_minimal_bundle()
    bb.seals.append(legacy_ev_ref)
    register("export-foreign-hash-seals-rejected", "negative", "Foreign sha256 evidence ref in top-level export seals[] rejected at §3 with malformed_bundle.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "shape", "failed", "malformed_bundle")])

    # 69. export-foreign-hash-checkpoints-rejected
    bb, _ = make_minimal_bundle()
    bb.checkpoints.append(legacy_ev_ref)
    register("export-foreign-hash-checkpoints-rejected", "negative", "Foreign sha256 evidence ref in top-level export checkpoints[] rejected at §3 with malformed_bundle.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "shape", "failed", "malformed_bundle")])

    # 70. export-foreign-hash-omissions-rejected
    bb, _ = make_minimal_bundle()
    bb.omissions.append({"reason": "withheld", "ref": legacy_bytes_ref})
    register("export-foreign-hash-omissions-rejected", "negative", "Foreign sha256 bytes ref in top-level export omissions[].ref rejected at §3 with malformed_bundle.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "shape", "failed", "malformed_bundle")])

    # 71. export-foreign-hash-keys-rejected
    bb, _ = make_minimal_bundle()
    bb.keys[legacy_kid_256] = {"algorithm": "ml-dsa-87", "bytes": b64(gw.pk), "keyid": legacy_kid_256}
    register("export-foreign-hash-keys-rejected", "negative", "Foreign sha256 keyid in top-level export keys[].keyid rejected at §3 with malformed_bundle.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "shape", "failed", "malformed_bundle")])

    # 72. export-foreign-hash-publication-proofs-rejected
    bb, valid_rec_ref = make_minimal_bundle()
    bb.publication_proofs.append(
        {
            "commitment": valid_rec_ref,
            "proofRef": bytes_ref_sha384(b"proof"),
            "targetProfileRef": legacy_bytes_ref,
        }
    )
    register("export-foreign-hash-publication-proofs-rejected", "negative", "Foreign sha256 ref in top-level export publicationProofs[].targetProfileRef rejected at §3 with malformed_bundle.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "shape", "failed", "malformed_bundle")])

    # 73. export-foreign-hash-proofs-rejected
    bb, valid_rec_ref = make_minimal_bundle()
    bb.proofs.append({"index": 0, "record": valid_rec_ref, "seal": valid_rec_ref, "siblings": [legacy_dig]})
    register("export-foreign-hash-proofs-rejected", "negative", "Foreign sha256 sibling digest in top-level export proofs[].siblings[] rejected at §3 with malformed_bundle.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "shape", "failed", "malformed_bundle")])

    # 74. export-foreign-hash-scope-frontier-rejected
    bb, _ = make_minimal_bundle()
    bb.scope_at.append({"event": legacy_ev_ref, "seq": 1, "stream": "urn:r5e:stream:vectors:gateway:0"})
    register("export-foreign-hash-scope-frontier-rejected", "negative", "Foreign sha256 event ref in top-level export scope.at[].event rejected at §3 with malformed_bundle.", bb, expect_failed=1, expect_incomplete=0, must_have_findings=[(1, "shape", "failed", "malformed_bundle")])

    # 75. custom-def-foreign-hash-pattern-rejected
    custom_pat_kind = "example.com/v1/CustomRefRecord"
    custom_pat_def = {
        "conformsTo": [],
        "description": "Custom extension kind using a non-base ref regex pattern to verify suite hash enforcement applies beyond base pattern strings.",
        "format": "r5e.kind-definition/v1",
        "kind": custom_pat_kind,
        "naming": {"mode": "content"},
        "requiresAuthority": False,
        "schema": {
            "additionalProperties": False,
            "properties": {
                "linkedEvidence": {
                    "pattern": "^evidence:(sha256|sha384):[0-9a-f]{64,96}$",
                    "type": "string",
                }
            },
            "required": ["linkedEvidence"],
        },
        "signatures": 1,
        "substrate": "event",
    }
    bb = BundleBuilder(base_idx)
    custom_pat_ref = bb.add_json_blob(custom_pat_def)
    bb.add_publication(pub, extra_defs={custom_pat_kind: custom_pat_ref})
    custom_pat_prof = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:gateway:"],
                "issuerKeys": [gw.keyid],
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={custom_pat_kind: custom_pat_ref},
    )
    bb.add_record(
        kind="CustomRefRecord",
        api_version="example.com/v1",
        body={"linkedEvidence": legacy_ev_ref},
        signers=[gw],
        stream="urn:r5e:stream:vectors:custom-ref",
        seq=1,
        previous=None,
        captured_at="2026-12-03T12:16:00Z",
        profile_ref=custom_pat_prof,
        schema_ref_override=custom_pat_ref,
    )
    register(
        "custom-def-foreign-hash-pattern-rejected",
        "negative",
        "Custom DefinitionPublished extension kind using non-base regex '^evidence:(sha256|sha384):[0-9a-f]{64,96}$' carrying a legacy sha256 ref fails Layer 2 body (body_does_not_match_definition).",
        bb,
        expect_failed=1,
        expect_incomplete=0,
        must_have_findings=[(2, "body", "failed", "body_does_not_match_definition")],
    )

    # =======================================================================
    # GROUP H: FROZEN CORE DEFINITION PIN, CODE-LEVEL BINDINGS & UNPINNED EXTENSIONS (5 cases)
    # =======================================================================
    evil = kp.mldsa("attacker-key-1")
    evil2 = kp.mldsa("attacker-root-2")
    evil_gw = kp.mldsa("attacker-gw")

    # 76. forged-core-def-recovery-roots-changed (bundle-supplied RootsChanged stripping matchesSigner/derives)
    forged_rc_def = json.loads(json.dumps(base_defs[base_idx["provenance.r5e.io/v2/RootsChanged"]]))
    forged_rc_def["schema"]["properties"]["signer"].pop("matchesSigner", None)
    forged_rc_def["schema"]["properties"]["signer"].pop("derives", None)
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc, recovery_keys=[rec1])
    forged_rc_ref = bb.add_json_blob(forged_rc_def)
    evil_prof = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:node:", "urn:r5e:gateway:"],
                "issuerKeys": sorted([evil.keyid, evil2.keyid, evil_gw.keyid]),
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={"provenance.r5e.io/v2/RootsChanged": forged_rc_ref},
    )
    bb.add_record(
        "RootsChanged",
        {
            "authorization": "recovery",
            "chain": dep_ref,
            "reason": "forged recovery takeover",
            "replaces": dep_ref,
            "roots": [_root_entry(evil2, "hsm")],
            "signer": rec1.keyid,
            "signerKey": evil.pub_obj(),
            "threshold": 1,
        },
        [evil],
        "urn:r5e:stream:vectors:start",
        3,
        dep_ref,
        "2026-12-03T10:30:00Z",
        evil_prof,
        actor="urn:r5e:node:vectors",
        schema_ref_override=forged_rc_ref,
    )
    bb.add_record(
        "Endorsement",
        {
            "kinds": ["provenance.r5e.io/v2/ToolCall"],
            "mayEndorse": False,
            "notAfter": "2026-12-04T00:00:00Z",
            "notBefore": "2026-12-03T10:00:00Z",
            "subject": evil_gw.keyid,
        },
        [evil2],
        "urn:r5e:stream:vectors:auth:evil",
        1,
        None,
        "2026-12-03T11:00:00Z",
        evil_prof,
    )
    bb.add_tool_call(evil_gw, evil_prof)
    register(
        "forged-core-def-recovery-roots-changed",
        "negative",
        "Attacker carries a forged RootsChanged definition dropping matchesSigner/derives on signer so an unprivileged key claims recovery signer without recovery key signing: Core/Provenance digest pin and code-level bindings fail closed (core_definition_mismatch, invalid_start_record, no_standing).",
        bb,
        trusted_chain=dep_ref,
        expect_failed=5,
        expect_incomplete=0,
        must_have_findings=[
            (2, "body", "failed", "core_definition_mismatch"),
            (2, "start", "failed", "invalid_start_record"),
            (2, "authority", "failed", "no_standing"),
        ],
    )

    # 77. forged-core-def-delegated-endorsement-2sig
    forged_end_def = json.loads(json.dumps(base_defs[base_idx["provenance.r5e.io/v2/Endorsement"]]))
    forged_end_def["signatures"] = 2
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    forged_end_ref = bb.add_json_blob(forged_end_def)
    prof_e = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:gateway:", "urn:r5e:node:"],
                "issuerKeys": sorted([r_pqc.keyid, op.keyid, gw.keyid]),
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={"provenance.r5e.io/v2/Endorsement": forged_end_ref},
    )
    prof_base = std_work_profile(bb, [r_pqc, op, gw])
    l0_op, _ = bb.add_record(
        "Endorsement",
        {
            "kinds": ["provenance.r5e.io/v2/ToolCall"],
            "mayEndorse": True,
            "notAfter": "2026-12-04T00:00:00Z",
            "notBefore": "2026-12-03T00:00:00Z",
            "subject": op.keyid,
        },
        [r_pqc, r_hw],
        "urn:r5e:stream:vectors:auth:op",
        1,
        None,
        "2026-12-03T11:00:00Z",
        prof_base,
    )
    bb.add_record(
        "Endorsement",
        {
            "kinds": ["provenance.r5e.io/v2/ToolCall"],
            "mayEndorse": False,
            "notAfter": "2026-12-04T00:00:00Z",
            "notBefore": "2026-12-03T00:00:00Z",
            "parent": l0_op,
            "subject": gw.keyid,
        },
        [op, stray],
        "urn:r5e:stream:vectors:auth:gw",
        1,
        None,
        "2026-12-03T11:10:00Z",
        prof_e,
        schema_ref_override=forged_end_ref,
    )
    bb.add_tool_call(gw, prof_base)
    register(
        "forged-core-def-delegated-endorsement-2sig",
        "negative",
        "Forged bundle-supplied Endorsement definition raising signatures to 2 for a delegated Endorsement (with parent) fails closed via Core/Provenance digest pin (core_definition_mismatch on body & authority) and grants zero standing to downstream ToolCall.",
        bb,
        trusted_chain=dep_ref,
        expect_failed=4,
        expect_incomplete=0,
        must_have_findings=[
            (2, "body", "failed", "core_definition_mismatch"),
            (2, "authority", "failed", "core_definition_mismatch"),
            (2, "authority", "failed", "no_standing"),
        ],
    )

    # 78. forged-core-def-deployment-no-claimedby-sig
    forged_dep_def = json.loads(json.dumps(base_defs[base_idx["provenance.r5e.io/v2/Deployment"]]))
    forged_dep_def["signatures"] = 1
    forged_dep_def["schema"]["properties"]["claimedBy"].pop("matchesSigner", None)
    bb = BundleBuilder(base_idx)
    pub_ref, _ = bb.add_publication(pub)
    forged_dep_ref = bb.add_json_blob(forged_dep_def)
    start_prof_f = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:node:", "urn:r5e:gateway:"],
                "issuerKeys": [boot.keyid],
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={"provenance.r5e.io/v2/Deployment": forged_dep_ref},
    )
    cs_ref, _ = bb.add_record(
        "ChainStarted",
        {
            "bootstrap": boot.keyid,
            "bootstrapKey": boot.pub_obj(),
            "definitions": [{"definition": ref, "kind": kp} for kp, ref in sorted(base_idx.items())],
            "deployment": "vectors",
            "publication": pub_ref,
            "publisher": pub.keyid,
            "suite": SUITE_CNSA2_V1,
        },
        [boot],
        "urn:r5e:stream:vectors:start",
        1,
        None,
        "2026-12-03T10:00:00Z",
        start_prof_f,
        actor="urn:r5e:node:vectors",
    )
    dep_forged_ref, _ = bb.add_record(
        "Deployment",
        {
            "accepts": cs_ref,
            "bootstrap": boot.keyid,
            "claimedBy": r_pqc.keyid,
            "roots": [_root_entry(r_pqc, "hsm")],
            "threshold": 1,
        },
        [boot],
        "urn:r5e:stream:vectors:start",
        2,
        cs_ref,
        "2026-12-03T10:01:00Z",
        start_prof_f,
        actor="urn:r5e:node:vectors",
        schema_ref_override=forged_dep_ref,
    )
    register(
        "forged-core-def-deployment-no-claimedby-sig",
        "negative",
        "Forged bundle-supplied Deployment definition dropping claimedBy co-signature (signatures: 1) fails closed via Core/Provenance digest pin (core_definition_mismatch and invalid_start_record).",
        bb,
        trusted_chain=dep_forged_ref,
        expect_failed=3,
        expect_incomplete=0,
        must_have_findings=[
            (2, "body", "failed", "core_definition_mismatch"),
            (2, "start", "failed", "invalid_start_record"),
        ],
    )

    # 79. forged-core-def-tampered-schema-ref (EpochSeal using altered carried schemaRef)
    forged_seal_def = json.loads(json.dumps(base_defs[base_idx["provenance.r5e.io/v2/EpochSeal"]]))
    forged_seal_def["description"] = "Tampered EpochSeal definition"
    bb = BundleBuilder(base_idx)
    _, _, dep_ref, _ = _setup_genesis(bb, pub, boot, [r_pqc], 1, r_pqc)
    forged_seal_ref = bb.add_json_blob(forged_seal_def)
    prof_s = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:gateway:", "urn:r5e:node:"],
                "issuerKeys": sorted([r_pqc.keyid, gw.keyid, sealer.keyid]),
                "sealerKeys": [sealer.keyid],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={"provenance.r5e.io/v2/EpochSeal": forged_seal_ref},
    )
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/ToolCall"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": gw.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:gw", 1, None, "2026-12-03T11:00:00Z", prof_s)
    bb.add_record("Endorsement", {"kinds": ["provenance.r5e.io/v2/EpochSeal"], "mayEndorse": False, "notAfter": "2026-12-04T00:00:00Z", "notBefore": "2026-12-03T00:00:00Z", "subject": sealer.keyid}, [r_pqc], "urn:r5e:stream:vectors:auth:sealer", 1, None, "2026-12-03T11:00:00Z", prof_s)
    w_ref, _ = bb.add_tool_call(gw, prof_s)
    manifest_s = {"events": [w_ref], "format": "r5e.provenance-epoch/v2"}
    mref_s = bb.add_json_blob(manifest_s)
    root_s = "sha384:" + merkle_root_bytes_sha384([bytes.fromhex(w_ref.split(":", 2)[2])]).hex()
    sref_f, _ = bb.add_record(
        "EpochSeal",
        {"firstSeq": 1, "lastSeq": 1, "manifestRef": mref_s, "root": root_s, "stream": "urn:r5e:stream:vectors:gateway:0"},
        [sealer],
        "urn:r5e:stream:vectors:control",
        1,
        None,
        "2026-12-03T12:05:00Z",
        prof_s,
        schema_ref_override=forged_seal_ref,
    )
    bb.seals.append(sref_f)
    register(
        "forged-core-def-tampered-schema-ref",
        "negative",
        "EpochSeal referencing a tampered bundle-supplied EpochSeal schemaRef fails closed via Core/Provenance digest pin (core_definition_mismatch on body & authority, definition_differs_from_published on publication).",
        bb,
        trusted_chain=dep_ref,
        expect_failed=3,
        expect_incomplete=0,
        must_have_findings=[
            (2, "body", "failed", "core_definition_mismatch"),
            (2, "publication", "failed", "definition_differs_from_published"),
            (2, "authority", "failed", "core_definition_mismatch"),
        ],
    )

    # 80. extension-unpinned-definition-rejected
    unpinned_ext_kind = "example.com/v1/UnpublishedExt"
    unpinned_ext_def = {
        "conformsTo": [],
        "description": "Unpublished extension kind carried only in blobs[] without a trusted DefinitionPublished.",
        "format": "r5e.kind-definition/v1",
        "kind": unpinned_ext_kind,
        "naming": {"mode": "content"},
        "requiresAuthority": False,
        "schema": {
            "additionalProperties": False,
            "properties": {"note": {"type": "string"}},
            "required": ["note"],
        },
        "signatures": 1,
        "substrate": "event",
    }
    bb = BundleBuilder(base_idx)
    bb.add_publication(pub)
    unpinned_ext_ref = bb.add_json_blob(unpinned_ext_def)
    unpinned_prof = bb.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:gateway:"],
                "issuerKeys": [gw.keyid],
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={unpinned_ext_kind: unpinned_ext_ref},
    )
    bb.add_record(
        kind="UnpublishedExt",
        api_version="example.com/v1",
        body={"note": "smuggled without trusted publication"},
        signers=[gw],
        stream="urn:r5e:stream:vectors:unpinned-ext",
        seq=1,
        previous=None,
        captured_at="2026-12-03T12:17:00Z",
        profile_ref=unpinned_prof,
        schema_ref_override=unpinned_ext_ref,
    )
    register(
        "extension-unpinned-definition-rejected",
        "incomplete",
        "Non-base extension kind carried only in bundle blobs[] without a trusted DefinitionPublished or installed pin (even declaring requiresAuthority: false) cannot achieve authority: ok — emits incomplete publication (publication_not_carried) and incomplete authority (unauthenticated_definition).",
        bb,
        expect_failed=0,
        expect_incomplete=2,
        must_have_findings=[
            (2, "authority", "incomplete", "unauthenticated_definition"),
            (2, "publication", "incomplete", "publication_not_carried"),
        ],
    )

    # =======================================================================
    # GROUP I: TWO-READER EXTENSION TRUST, R5E ENDORSEMENT & CORE PIN ACCEPTANCE (5 cases)
    # =======================================================================
    acme_pub = kp.mldsa("acme-publisher")
    r5e_endorser = kp.mldsa("r5e-endorser")
    acme_ext_kind = "acme.example.com/v1/ReleaseAttestation"
    acme_ext_def = {
        "conformsTo": [],
        "description": "Third-party extension kind for two-reader namespace-scoped publisher trust and separate R5E endorsement verification.",
        "format": "r5e.kind-definition/v1",
        "kind": acme_ext_kind,
        "naming": {"mode": "content"},
        "requiresAuthority": True,
        "schema": {
            "additionalProperties": False,
            "properties": {
                "artifactDigest": {"pattern": "^[a-z0-9-]+:[0-9a-f]+$", "type": "string"},
                "releaseTag": {"type": "string"},
            },
            "required": ["releaseTag", "artifactDigest"],
        },
        "signatures": 1,
        "substrate": "event",
    }

    def build_acme_two_reader_bundle(include_r5e_endorsement: bool) -> tuple[BundleBuilder, str, str, str | None]:
        b_ext = BundleBuilder(base_idx)
        _, _, dep_r, _ = _setup_genesis(b_ext, pub, boot, [r_pqc, r_hw], 2, r_pqc)
        ext_ref = b_ext.add_json_blob(acme_ext_def)
        acme_pub_prof = b_ext.make_profile(
            [
                {
                    "actorPrefixes": ["urn:r5e:publisher:"],
                    "issuerKeys": sorted([acme_pub.keyid, r5e_endorser.keyid]),
                    "sealerKeys": [],
                    "streamPrefix": "urn:r5e:stream:publisher:",
                }
            ]
        )
        b_ext.add_record(
            kind="DefinitionPublished",
            body={"definitions": [{"definition": ext_ref, "kind": acme_ext_kind}]},
            signers=[acme_pub],
            stream="urn:r5e:stream:publisher:acme:v1",
            seq=1,
            previous=None,
            captured_at="2026-12-03T10:05:00Z",
            profile_ref=acme_pub_prof,
            actor="urn:r5e:publisher:acme",
        )
        r5e_end_ref: str | None = None
        if include_r5e_endorsement:
            r5e_end_ref, _ = b_ext.add_record(
                kind="DefinitionPublished",
                body={"definitions": [{"definition": ext_ref, "kind": acme_ext_kind}]},
                signers=[r5e_endorser],
                stream="urn:r5e:stream:publisher:r5e:endorsements",
                seq=1,
                previous=None,
                captured_at="2026-12-03T10:06:00Z",
                profile_ref=acme_pub_prof,
                actor="urn:r5e:publisher:r5e",
            )
        work_prof = b_ext.make_profile(
            [
                {
                    "actorPrefixes": ["urn:r5e:gateway:", "urn:r5e:node:"],
                    "issuerKeys": sorted([r_pqc.keyid, gw.keyid, sealer.keyid]),
                    "sealerKeys": [sealer.keyid],
                    "streamPrefix": "urn:r5e:stream:vectors:",
                }
            ],
            schema_overrides={acme_ext_kind: ext_ref},
        )
        b_ext.add_record(
            "Endorsement",
            {
                "kinds": ["provenance.r5e.io/v2/ToolCall", acme_ext_kind],
                "mayEndorse": False,
                "notAfter": "2026-12-04T00:00:00Z",
                "notBefore": "2026-12-03T00:00:00Z",
                "subject": gw.keyid,
            },
            [r_pqc, r_hw],
            "urn:r5e:stream:vectors:auth:acme-gw",
            1,
            None,
            "2026-12-03T11:00:00Z",
            work_prof,
        )
        b_ext.add_record(
            "Endorsement",
            {
                "kinds": ["provenance.r5e.io/v2/EpochSeal"],
                "mayEndorse": False,
                "notAfter": "2026-12-04T00:00:00Z",
                "notBefore": "2026-12-03T00:00:00Z",
                "subject": sealer.keyid,
            },
            [r_pqc, r_hw],
            "urn:r5e:stream:vectors:auth:acme-sealer",
            1,
            None,
            "2026-12-03T11:01:00Z",
            work_prof,
        )
        tc_ref, _ = b_ext.add_tool_call(
            gw,
            work_prof,
            stream="urn:r5e:stream:vectors:acme:releases",
            seq=1,
            previous=None,
            captured_at="2026-12-03T11:59:00Z",
            cmd="build-release v1.0.0",
        )
        ext_rec_ref, _ = b_ext.add_record(
            kind="ReleaseAttestation",
            api_version="acme.example.com/v1",
            body={
                "artifactDigest": "sha384:" + hashlib.sha384(b"acme-release-v1.0.0").hexdigest(),
                "releaseTag": "v1.0.0",
            },
            signers=[gw],
            stream="urn:r5e:stream:vectors:acme:releases",
            seq=2,
            previous=tc_ref,
            captured_at="2026-12-03T12:00:00Z",
            profile_ref=work_prof,
            schema_ref_override=ext_ref,
        )
        b_ext.add_epoch_seal(
            sealer,
            work_prof,
            "urn:r5e:stream:vectors:acme:releases",
            [tc_ref, ext_rec_ref],
            captured_at="2026-12-03T12:05:00Z",
            add_proof_indices=[1],
        )
        return b_ext, dep_r, ext_ref, r5e_end_ref

    # 81. extension-two-reader-trusted-publisher (Reader A trusts acme_pub for acme.example.com -> exit 0, r5eEndorsed=false)
    bb_a, dep_acme, acme_def_ref, _ = build_acme_two_reader_bundle(include_r5e_endorsement=False)
    rep_a = register(
        "extension-two-reader-trusted-publisher",
        "positive",
        "Two-reader acceptance (Reader A): sealed extension bundle with RFC 9162 SHA-384 Merkle inclusion proof; reader pins trustedChain and trusts Acme publisher scoped to acme.example.com without R5E endorsement -> signature ok, publication ok, authority ok, epoch ok, membership ok (exit 0), report.definitions shows exact schemaRef and r5eEndorsed=false.",
        bb_a,
        trusted_chain=dep_acme,
        trusted_publishers=[f"{pub.keyid}=r5e.io", f"{acme_pub.keyid}=acme.example.com"],
        expect_failed=0,
        expect_incomplete=0,
        must_have_findings=[
            (1, "signature", "ok", "ok"),
            (2, "publication", "ok", "ok"),
            (2, "authority", "ok", "ok"),
            (3, "epoch", "ok", "ok"),
            (3, "membership", "ok", "ok"),
        ],
    )
    assert rep_a.get("definitions") == [
        {"kind": acme_ext_kind, "r5eEndorsed": False, "r5eEndorsementRef": None, "schemaRef": acme_def_ref}
    ]

    # 82. extension-two-reader-untrusted-publisher (Reader B: EXACT SAME SEALED BUNDLE, wrong publisher scope -> authority unestablished, epoch/membership ok, r5eEndorsed=false)
    bb_b, dep_acme_b, acme_def_ref_b, _ = build_acme_two_reader_bundle(include_r5e_endorsement=False)
    assert encode_canonical_json(bb_a.build()) == encode_canonical_json(bb_b.build())
    rep_b = register(
        "extension-two-reader-untrusted-publisher",
        "incomplete",
        "Two-reader acceptance (Reader B): byte-identical sealed extension bundle as Reader A, but Acme publisher is scoped only to other.example.com -> signature ok, body ok, epoch ok, membership ok, authority unestablished (incomplete / unauthenticated_definition), report.definitions shows exact schemaRef and r5eEndorsed=false.",
        bb_b,
        trusted_chain=dep_acme_b,
        trusted_publishers=[f"{pub.keyid}=r5e.io", f"{acme_pub.keyid}=other.example.com"],
        expect_failed=0,
        expect_incomplete=3,
        must_have_findings=[
            (1, "signature", "ok", "ok"),
            (2, "body", "ok", "ok"),
            (2, "publication", "incomplete", "publisher_not_trusted"),
            (2, "authority", "incomplete", "unauthenticated_definition"),
            (3, "epoch", "ok", "ok"),
            (3, "membership", "ok", "ok"),
        ],
    )
    assert rep_b.get("definitions") == [
        {"kind": acme_ext_kind, "r5eEndorsed": False, "r5eEndorsementRef": None, "schemaRef": acme_def_ref_b}
    ]

    # 83. extension-two-reader-no-publisher-pin (Reader C: EXACT SAME SEALED BUNDLE, ZERO --trusted-publisher pins -> start/signature/body/epoch/membership ok, base ToolCall authority ok, extension authority incomplete/unauthenticated_definition)
    bb_z, dep_acme_z, acme_def_ref_z, _ = build_acme_two_reader_bundle(include_r5e_endorsement=False)
    assert encode_canonical_json(bb_a.build()) == encode_canonical_json(bb_z.build())
    rep_z = register(
        "extension-two-reader-no-publisher-pin",
        "incomplete",
        "Two-reader acceptance (zero-pin reader): byte-identical sealed extension bundle as Reader A/B, with trustedChain pinned and ZERO --trusted-publisher pins -> frozen Core/Provenance records still authenticate (start ok, ToolCall/EpochSeal authority ok), extension verifies signature/body/epoch/membership ok while authority stays unestablished (incomplete / unauthenticated_definition), report.definitions shows exact schemaRef and r5eEndorsed=false.",
        bb_z,
        trusted_chain=dep_acme_z,
        trusted_publishers=[],
        expect_failed=0,
        expect_incomplete=10,
        must_have_findings=[
            (1, "signature", "ok", "ok"),
            (2, "body", "ok", "ok"),
            (2, "start", "ok", "ok"),
            (2, "publication", "incomplete", "publisher_not_trusted"),
            (2, "authority", "ok", "ok"),
            (2, "authority", "incomplete", "unauthenticated_definition"),
            (3, "epoch", "ok", "ok"),
            (3, "membership", "ok", "ok"),
        ],
    )
    assert rep_z.get("definitions") == [
        {"kind": acme_ext_kind, "r5eEndorsed": False, "r5eEndorsementRef": None, "schemaRef": acme_def_ref_z}
    ]

    # 84. extension-two-reader-r5e-endorsed (Same sealed extension WITH separate cryptographic R5E endorsement evidence)
    bb_e, dep_acme_e, acme_def_ref_e, r5e_end_ref = build_acme_two_reader_bundle(include_r5e_endorsement=True)
    assert r5e_end_ref is not None
    rep_e = register(
        "extension-two-reader-r5e-endorsed",
        "positive",
        "Two-reader acceptance with sealed extension bundle and separate cryptographic R5E endorsement evidence (r5eEndorsers pin): Reader A establishes authority (exit 0), verifies epoch/membership ok, and report.definitions reports exact schemaRef with r5eEndorsed=true and r5eEndorsementRef.",
        bb_e,
        trusted_chain=dep_acme_e,
        trusted_publishers=[f"{pub.keyid}=r5e.io", f"{acme_pub.keyid}=acme.example.com"],
        r5e_endorsers=[r5e_endorser.keyid],
        expect_failed=0,
        expect_incomplete=0,
        must_have_findings=[
            (1, "signature", "ok", "ok"),
            (2, "authority", "ok", "ok"),
            (3, "epoch", "ok", "ok"),
            (3, "membership", "ok", "ok"),
        ],
    )
    assert rep_e.get("definitions") == [
        {"kind": acme_ext_kind, "r5eEndorsed": True, "r5eEndorsementRef": r5e_end_ref, "schemaRef": acme_def_ref_e}
    ]

    # 85. extension-cannot-redefine-core-or-provenance (Even a trusted publisher cannot redefine provenance.r5e.io/v2/ToolCall!)
    tampered_tc_def = json.loads(json.dumps(base_defs[base_idx["provenance.r5e.io/v2/ToolCall"]]))
    tampered_tc_def["description"] = "Tampered ToolCall definition attempting to weaken provenance.r5e.io/v2/ToolCall"
    tampered_tc_def["schema"]["required"] = [f for f in tampered_tc_def["schema"]["required"] if f != "tool"]
    bb_c = BundleBuilder(base_idx)
    _, _, dep_c, _ = _setup_genesis(bb_c, pub, boot, [r_pqc, r_hw], 2, r_pqc)
    tampered_tc_ref = bb_c.add_json_blob(tampered_tc_def)
    assert tampered_tc_ref != base_idx["provenance.r5e.io/v2/ToolCall"]
    redef_pub_prof = bb_c.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:publisher:"],
                "issuerKeys": [acme_pub.keyid],
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:publisher:",
            }
        ]
    )
    bb_c.add_record(
        kind="DefinitionPublished",
        body={"definitions": [{"definition": tampered_tc_ref, "kind": "provenance.r5e.io/v2/ToolCall"}]},
        signers=[acme_pub],
        stream="urn:r5e:stream:publisher:acme:redef",
        seq=1,
        previous=None,
        captured_at="2026-12-03T10:05:00Z",
        profile_ref=redef_pub_prof,
        actor="urn:r5e:publisher:acme",
    )
    tc_prof = bb_c.make_profile(
        [
            {
                "actorPrefixes": ["urn:r5e:gateway:", "urn:r5e:node:"],
                "issuerKeys": sorted([r_pqc.keyid, gw.keyid]),
                "sealerKeys": [],
                "streamPrefix": "urn:r5e:stream:vectors:",
            }
        ],
        schema_overrides={"provenance.r5e.io/v2/ToolCall": tampered_tc_ref},
    )
    bb_c.add_record(
        "Endorsement",
        {
            "kinds": ["provenance.r5e.io/v2/ToolCall"],
            "mayEndorse": False,
            "notAfter": "2026-12-04T00:00:00Z",
            "notBefore": "2026-12-03T00:00:00Z",
            "subject": gw.keyid,
        },
        [r_pqc, r_hw],
        "urn:r5e:stream:vectors:auth:gw",
        1,
        None,
        "2026-12-03T11:00:00Z",
        tc_prof,
    )
    bb_c.add_tool_call(gw, tc_prof, schema_ref_override=tampered_tc_ref)
    register(
        "extension-cannot-redefine-core-or-provenance",
        "negative",
        "Even when a publisher is trusted by the reader for provenance.r5e.io, attempting to redefine provenance.r5e.io/v2/ToolCall via DefinitionPublished fails closed on both body and authority with core_definition_mismatch.",
        bb_c,
        trusted_chain=dep_c,
        trusted_publishers=[f"{pub.keyid}=r5e.io", f"{acme_pub.keyid}=provenance.r5e.io,acme.example.com"],
        expect_failed=3,
        expect_incomplete=0,
        must_have_findings=[
            (2, "body", "failed", "core_definition_mismatch"),
            (2, "publication", "failed", "definition_differs_from_published"),
            (2, "authority", "failed", "core_definition_mismatch"),
        ],
    )

    return cases


def cross_verify_with_otp(cases: list[tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any]]]) -> None:
    """Cross-verify every ML-DSA-87 and ES384 signature against Erlang OTP 29 :crypto (OpenSSL 4.1)."""
    checks: list[tuple[str, str, str, str, str, bool]] = []  # (case, alg, pk_hex, msg_hex, sig_hex, expect_ok)
    seen = set()

    def der_ecdsa(sig96: bytes) -> bytes:
        def enc_int(b: bytes) -> bytes:
            b = b.lstrip(b"\x00") or b"\x00"
            if b[0] & 0x80:
                b = b"\x00" + b
            return bytes([0x02, len(b)]) + b
        body = enc_int(sig96[:48]) + enc_int(sig96[48:])
        return bytes([0x30, len(body)]) + body

    for name, _cat, _meta, bundle, rep in cases:
        key_map = {k["keyid"]: (k["algorithm"], base64.b64decode(k["bytes"])) for k in bundle["keys"]}
        sig_res_map = {
            (f["subject"], f["about"]): (f["result"], f["code"])
            for f in rep["findings"]
            if f["layer"] == 1 and f["check"] == "signature"
        }
        for rec in bundle["records"]:
            rref = rec["ref"]
            env = rec["envelope"]
            p_bytes = base64.b64decode(env["payload"])
            pae = dsse_pae(DSSE_PAYLOAD_TYPE_V2, p_bytes)
            for s in env["signatures"]:
                kid = s["keyid"]
                if kid not in key_map:
                    continue
                alg, pk = key_map[kid]
                sig = base64.b64decode(s["sig"])
                res_code = sig_res_map.get((rref, kid))
                if alg == "ml-dsa-87" and len(pk) == 2592 and res_code is not None:
                    # Only compare pure crypto verify when key_mismatch / role error did not preempt it
                    if res_code in (("ok", "ok"), ("failed", "bad_signature")):
                        expect = res_code == ("ok", "ok")
                        dedup = (alg, pk.hex(), pae.hex(), sig.hex(), expect)
                        if dedup not in seen:
                            seen.add(dedup)
                            checks.append((name, alg, pk.hex(), pae.hex(), sig.hex(), expect))
                elif alg == "es384" and len(pk) == 97 and len(sig) == 96 and res_code == ("ok", "ok"):
                    dedup = (alg, pk.hex(), pae.hex(), der_ecdsa(sig).hex(), True)
                    if dedup not in seen:
                        seen.add(dedup)
                        checks.append((name, alg, pk.hex(), pae.hex(), der_ecdsa(sig).hex(), True))

    # Write Erlang batch verification payload to stdin
    lines = []
    for idx, (cname, alg, pk_h, msg_h, sig_h, expect) in enumerate(checks):
        lines.append(f"{idx}|{cname}|{alg}|{pk_h}|{msg_h}|{sig_h}|{'true' if expect else 'false'}")
    payload = "\n".join(lines) + "\n"

    # Run small escript reading verification rows from stdin
    escript = (
        "#!/usr/bin/env escript\n"
        "main(_) ->\n"
        "  Data = read_all(<<>>),\n"
        "  Lines = string:split(binary_to_list(Data), \"\\n\", all),\n"
        "  lists:foreach(fun(Line) ->\n"
        "    case string:split(Line, \"|\", all) of\n"
        "      [Idx, Name, Alg, PkH, MsgH, SigH, ExpStr] ->\n"
        "        Pk = binary:decode_hex(list_to_binary(PkH)),\n"
        "        Msg = binary:decode_hex(list_to_binary(MsgH)),\n"
        "        Sig = binary:decode_hex(list_to_binary(SigH)),\n"
        "        Exp = (ExpStr =:= \"true\"),\n"
        "        Got = try\n"
        "          case Alg of\n"
        "            \"ml-dsa-87\" -> crypto:verify(mldsa87, none, Msg, Sig, Pk);\n"
        "            \"es384\" -> crypto:verify(ecdsa, sha384, Msg, Sig, [Pk, secp384r1])\n"
        "          end\n"
        "        catch _:_ -> false\n"
        "        end,\n"
        "        case Got =:= Exp of\n"
        "          true -> ok;\n"
        "          false ->\n"
        "            io:format(\"MISMATCH idx=~s case=~s alg=~s exp=~p got=~p~n\", [Idx, Name, Alg, Exp, Got]),\n"
        "            halt(1)\n"
        "        end;\n"
        "      _ -> ok\n"
        "    end\n"
        "  end, Lines),\n"
        "  io:format(\"OTP29_CROSS_VERIFIED_OK count=~p~n\", [length([L || L <- Lines, L =/= \"\"])]).\n"
        "read_all(Acc) ->\n"
        "  case io:get_chars('', 65536) of\n"
        "    eof -> Acc;\n"
        "    Chunk -> read_all(<<Acc/binary, (list_to_binary(Chunk))/binary>>)\n"
        "  end.\n"
    )
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".escript", delete=True) as tf:
        tf.write(escript)
        tf.flush()
        proc = subprocess.run(["escript", tf.name], input=payload, text=True, capture_output=True)
        if proc.returncode != 0:
            raise RuntimeError(f"OTP 29 cross-verification failed:\n{proc.stdout}\n{proc.stderr}")
        print(proc.stdout.strip())


def main() -> None:
    cross_verify = "--cross-verify-otp" in sys.argv
    base_idx, base_defs = load_base_definitions()
    kp = KeyPool()
    cases = _make_all_cases(kp, base_idx, base_defs)

    if CASES_DIR.exists():
        for child in CASES_DIR.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
    CASES_DIR.mkdir(parents=True, exist_ok=True)

    counts = {"positive": 0, "incomplete": 0, "negative": 0, "fips204_negative": 0}
    for name, cat, case_meta, bundle, rep in cases:
        counts[cat] += 1
        cdir = CASES_DIR / name
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "case.json").write_text(json.dumps(case_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (cdir / "bundle.json").write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (cdir / "expected-report.json").write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"Generated {len(cases)} r5e.suite/cnsa2-v1 conformance cases: {counts}")
    if cross_verify:
        cross_verify_with_otp(cases)


if __name__ == "__main__":
    main()
