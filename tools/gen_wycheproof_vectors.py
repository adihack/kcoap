"""Extract a few Wycheproof test cases (https://github.com/C2SP/wycheproof, Apache-2.0) into Kotlin sources of the
conformance suite (kcoap-crypto-testsuite), which replays them through any backend.

Usage: python3 -I gen_wycheproof_vectors.py <dir-with-testvectors_v1-json> <output-dir> <output-dir-pq> <commit>

It writes WycheproofVectors.kt, and WycheproofPostQuantumVectors.kt with ML-KEM and ML-DSA; and into the second
directory MlDsaKeysOutOfRange.kt, for the tests of kcoap-crypto-pq alone, since FIPS 204 asks no backend for that check.

Only the listed tcIds are kept: one or two for each kind of trap, in the sizes COSE uses. Wycheproof names no public
key for the private keys of its key agreements, which importKeyPair needs, so the script computes them, and each
shared secret again to be sure of them. A secret of zeros, which Wycheproof calls "acceptable", becomes a refusal:
CryptoBackend.keyAgreement asks for it (RFC 7748 §6). Of an ML-DSA signature that signing must give it writes the
SHA-256 digest, which says the same in 32 bytes.
"""
import hashlib
import json
import sys
from pathlib import Path

src, out, out_pq, commit = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
WIDTH = 96  # hex digits per line inside multi-line strings

# (key bits, nonce bits) of the 128-bit-tag cases: RFC 9053 §4.2.
CCM = {(128, 56): "AES_CCM_64_128_128", (256, 56): "AES_CCM_64_128_256",
       (128, 104): "AES_CCM_16_128_128", (256, 104): "AES_CCM_16_128_256"}
GCM = {(128, 96): "A128GCM", (192, 96): "A192GCM", (256, 96): "A256GCM"}
CHACHA = {(256, 96): "CHACHA20_POLY1305"}

SEALINGS = [
    ("aes_ccm", CCM, [236, 239, 266, 267, 270, 308, 311, 338, 339, 342]),
    ("aes_gcm", GCM, [1, 4, 39, 41, 66, 176, 178, 213, 92, 95, 128, 130, 155]),
    ("chacha20_poly1305", CHACHA, [2, 122, 146, 204, 206, 224, 226, 233, 315]),
]
AGREEMENTS = [
    ("ecdh_secp256r1_ecpoint", "P256", [1, 3, 4, 48, 54, 111, 315, 330, 332, 336, 340, 347]),
    ("ecdh_secp384r1_ecpoint", "P384", [1, 3, 6, 46, 95, 760, 773, 777, 781, 788]),
    ("x25519", "X25519", [1, 2, 34, 87, 103, 511, 69, 70, 71, 72, 73, 74, 75, 76]),
    ("x448", "X448", [1, 2, 72, 91, 503, 64, 65, 66, 70, 71]),
]
SIGNATURES = [
    ("ecdsa_secp256r1_sha256_p1363", "ES256",
     [1, 60, 61, 115, 117, 120, 154, 204, 229, 2, 4, 11, 18, 116, 121, 169, 205, 221]),
    ("ecdsa_secp384r1_sha384_p1363", "ES384",
     [1, 60, 61, 147, 149, 152, 182, 228, 253, 2, 4, 11, 18, 148, 153, 197, 229, 245]),
    ("ed25519", "EDDSA", [1, 2, 84, 119, 10, 31, 33, 42, 63, 67, 85]),
]
# A ciphertext that differs from the right one only after a zero byte.
DECAPSULATIONS = [("mlkem_512", "ML_KEM_512", [1]), ("mlkem_768", "ML_KEM_768", [1]), ("mlkem_1024", "ML_KEM_1024", [1])]
# Signatures with a value next to each bound of a round, the most rounds, the rare values of the sampling and rounding
# functions, one that is not deterministic, and two that depend on c * t0, which only a chosen key makes large enough.
SIGNINGS = [
    ("mldsa_44_sign_seed", "ML_DSA_44", [39, 41, *range(42, 50), 57, 60, 62, 63, *range(71, 84), 87, 90]),
    ("mldsa_65_sign_seed", "ML_DSA_65", [43, 45, *range(46, 54), 60, 64, 66, 67, *range(78, 91), 94, 109]),
    ("mldsa_87_sign_seed", "ML_DSA_87", [34, 36, *range(37, 45), 53, 56, 52, 58, *range(69, 82), 85, 100]),
    ("mldsa_44_sign_noseed", "ML_DSA_44", [64, 65]),
]
# Expanded keys whose s1 or s2 is out of range, although the public key belongs to them.
KEYS_OUT_OF_RANGE = [("mldsa_44_sign_noseed", "ML_DSA_44", [52, 53])]
# A coefficient of z exactly at the bound, in both directions, a hint whose counts go back, and one with a position too
# many.
VERDICTS = [
    ("mldsa_44_verify", "ML_DSA_44", [125, 126, 137]),
    ("mldsa_65_verify", "ML_DSA_65", [138, 160]),
    ("mldsa_87_verify", "ML_DSA_87", [152]),
]


def cases(file, tc_ids):
    doc = json.loads((src / f"{file}_test.json").read_text())
    found = {t["tcId"]: (g, t) for g in doc["testGroups"] for t in g["tests"] if t["tcId"] in tc_ids}
    assert sorted(found) == sorted(tc_ids), (file, sorted(found))
    return [(f"{file} tcId {i}", *found[i]) for i in tc_ids]


# ---- The curves, only to compute public keys: nothing here is constant time or fit for real keys.

class Curve:
    def __init__(self, p, b, gx, gy, size):
        self.p, self.b, self.g, self.size = p, b, (gx, gy), size

    def add(self, one, other):
        if one is None or other is None:
            return one or other
        (x1, y1), (x2, y2) = one, other
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, self.p) if one == other else (y2 - y1) * pow(x2 - x1, -1, self.p)
        x3 = (slope * slope - x1 - x2) % self.p
        return x3, (slope * (x1 - x3) - y1) % self.p

    def times(self, k, point):
        result = None
        while k:
            if k & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            k >>= 1
        return result

    def on_curve(self, point):
        return max(point) < self.p and (point[1] ** 2 - point[0] ** 3 + 3 * point[0] - self.b) % self.p == 0

    def encode(self, point):
        return "04" + "".join(c.to_bytes(self.size, "big").hex() for c in point)

    def decode(self, text):
        raw = bytes.fromhex(text)
        assert raw[0] == 4 and len(raw) == 1 + 2 * self.size
        return int.from_bytes(raw[1:1 + self.size], "big"), int.from_bytes(raw[1 + self.size:], "big")


# SEC 2 v2 §2.4.2 and §2.5.1.
EC = {
    "P256": Curve(
        2**256 - 2**224 + 2**192 + 2**96 - 1, 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5, 32),
    "P384": Curve(
        2**384 - 2**128 - 2**96 + 2**32 - 1,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F, 48),
}


def montgomery(kind, scalar, u):
    """RFC 7748 §5: X25519 or X448 of two hex strings."""
    bits, a24, p = (255, 121665, 2**255 - 19) if kind == "X25519" else (448, 39081, 2**448 - 2**224 - 1)
    k, x1 = bytearray.fromhex(scalar), bytearray.fromhex(u)
    if kind == "X25519":
        k[0] &= 248
        k[31] = k[31] & 127 | 64
        x1[31] &= 127
    else:
        k[0] &= 252
        k[55] |= 128
    k, x1 = int.from_bytes(k, "little"), int.from_bytes(x1, "little") % p
    x2, z2, x3, z3 = 1, 0, x1, 1
    for t in reversed(range(bits)):
        bit = k >> t & 1
        if bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        da, cb = d * a, c * b
        e = a * a - b * b
        x3, z3 = pow(da + cb, 2, p), x1 * pow(da - cb, 2, p) % p
        x2, z2 = a * a * b * b % p, e * (a * a + a24 * e) % p
        if bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(len(u) // 2, "little").hex()


def agreement(kind, test):
    """private key, public key, peer's public key, and the shared secret or None when there must be none."""
    peer = test["public"]
    if kind in EC:
        curve = EC[kind]
        scalar = int(test["private"], 16)
        point = curve.decode(peer)
        shared = test["shared"] if test["result"] == "valid" else None
        assert curve.on_curve(point) == (shared is not None), test["tcId"]
        if shared:
            assert curve.times(scalar, point)[0] == int(shared, 16), test["tcId"]
        return scalar.to_bytes(curve.size, "big").hex(), curve.encode(curve.times(scalar, curve.g)), peer, shared
    base = {"X25519": "09".ljust(64, "0"), "X448": "05".ljust(112, "0")}[kind]
    assert len(peer) == len(base) and montgomery(kind, test["private"], peer) == test["shared"], test["tcId"]
    shared = test["shared"] if int(test["shared"], 16) else None
    return test["private"], montgomery(kind, test["private"], base), peer, shared


# ---- Kotlin

def kotlin(value):
    if value is None or isinstance(value, bool):
        return {None: "null", True: "true", False: "false"}[value]
    if isinstance(value, tuple):
        return value[0]
    if len(value) <= WIDTH:
        return f'"{value}"'
    lines = [" " * 12 + value[i:i + WIDTH] for i in range(0, len(value), WIDTH)]
    return '"""\n' + "\n".join(lines) + "\n" + " " * 8 + '"""'


def listing(name, type_name, kdoc, rows):
    text = [f"/** {kdoc} */", f"internal val {name}: List<{type_name}> = listOf("]
    for comment, fields in rows:
        text.append(f"    // {comment}")
        text.append(f"    {type_name}(")
        text += [f"        {field} = {kotlin(value)}," for field, value in fields.items()]
        text.append("    ),")
    return "\n".join(text + [")"])


def remark(test):
    comment = f" ({test['comment']})" if test.get("comment") else ""
    return f"{test['result']}: {', '.join(test['flags'])}{comment}"


sealings = []
for file, algorithms, tc_ids in SEALINGS:
    for name, group, test in cases(file, tc_ids):
        assert group["tagSize"] == 128 and test["result"] in ("valid", "invalid"), name
        sealings.append((remark(test), {
            "name": name, "algorithm": (f"AeadAlgorithm.{algorithms[group['keySize'], group['ivSize']]}",),
            "key": test["key"], "nonce": test["iv"], "associatedData": test["aad"], "plaintext": test["msg"],
            "sealed": test["ct"] + test["tag"], "isValid": test["result"] == "valid",
        }))

agreements = []
for file, kind, tc_ids in AGREEMENTS:
    for name, _, test in cases(file, tc_ids):
        private, public, peer, shared = agreement(kind, test)
        agreements.append((remark(test), {
            "name": name, "type": (f"KeyType.{kind}",), "privateKey": private, "publicKey": public,
            "peerPublicKey": peer, "sharedSecret": shared,
        }))

decapsulations = []
for file, algorithm, tc_ids in DECAPSULATIONS:
    for name, group, test in cases(file, tc_ids):
        assert test["result"] == "valid", name
        decapsulations.append((remark(test), {
            "name": name, "algorithm": (f"KemAlgorithm.{algorithm}",), "seed": test["seed"], "ciphertext": test["c"],
            "sharedSecret": test["K"],
        }))

signings = []
for file, algorithm, tc_ids in SIGNINGS:
    for name, group, test in cases(file, tc_ids):
        assert not test.get("ctx") and test["result"] == "valid", name
        signings.append((remark(test), {
            "name": name, "algorithm": (f"SignatureAlgorithm.{algorithm}",),
            "privateKey": group.get("privateSeed") or group["privateKey"], "message": test["msg"],
            "rnd": test.get("rnd"), "signatureSha256": hashlib.sha256(bytes.fromhex(test["sig"])).hexdigest(),
        }))

keys_out_of_range = []
for file, algorithm, tc_ids in KEYS_OUT_OF_RANGE:
    for name, group, test in cases(file, tc_ids):
        assert test["result"] == "invalid", name
        keys_out_of_range.append((remark(test), {
            "name": name, "type": (f"KeyType.{algorithm}",), "privateKey": group["privateKey"],
        }))

verdicts = []
for file, algorithm, tc_ids in VERDICTS:
    for name, group, test in cases(file, tc_ids):
        assert not test.get("ctx") and test["result"] == "invalid", name
        verdicts.append((remark(test), {
            "name": name, "algorithm": (f"SignatureAlgorithm.{algorithm}",), "publicKey": group["publicKey"],
            "message": test["msg"], "signature": test["sig"], "isValid": False,
        }))

signatures = []
for file, algorithm, tc_ids in SIGNATURES:
    for name, group, test in cases(file, tc_ids):
        assert test["result"] in ("valid", "invalid"), name
        key = group["publicKey"]
        signatures.append((remark(test), {
            "name": name, "algorithm": (f"SignatureAlgorithm.{algorithm}",),
            "publicKey": key.get("uncompressed") or key["pk"], "message": test["msg"], "signature": test["sig"],
            "isValid": test["result"] == "valid",
        }))

LICENSE = """\
//
// Copyright 2016-2026 The Wycheproof Authors. Licensed under the Apache License, Version 2.0; you may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0, and it is this repository's LICENSE file too."""

HEADER = f"""\
// A subset of Project Wycheproof's test vectors (https://github.com/C2SP/wycheproof, commit
// {commit}, testvectors_v1), changed in form only: chosen by
// tools/gen_wycheproof_vectors.py, which lists the cases, and written as Kotlin, with the public key of each private
// key added. Do not edit by hand.
{LICENSE}
package dev.kcoap.crypto.testsuite.vectors

import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm

/** An AEAD's ciphertext and tag, [sealed], which opens to [plaintext] or, unless [isValid], does not open. */
internal class WycheproofSealing(
    val name: String,
    val algorithm: AeadAlgorithm,
    val key: String,
    val nonce: String,
    val associatedData: String,
    val plaintext: String,
    val sealed: String,
    val isValid: Boolean,
)

/** A key agreement with [peerPublicKey]; without a [sharedSecret], the peer's key must be refused. */
internal class WycheproofAgreement(
    val name: String,
    val type: KeyType,
    val privateKey: String,
    val publicKey: String,
    val peerPublicKey: String,
    val sharedSecret: String?,
)

/** A signature in COSE's encoding, `r || s` for ECDSA, and whether it verifies. */
internal class WycheproofSignature(
    val name: String,
    val algorithm: SignatureAlgorithm,
    val publicKey: String,
    val message: String,
    val signature: String,
    val isValid: Boolean,
)
"""

PQ_HEADER = f"""\
// Cases for ML-KEM and ML-DSA of Project Wycheproof's test vectors (https://github.com/C2SP/wycheproof, commit
// {commit}, testvectors_v1), changed in form only: chosen by
// tools/gen_wycheproof_vectors.py, which lists the cases, and written as Kotlin, with a digest in the place of each
// signature that signing must give. Do not edit by hand.
{LICENSE}
package dev.kcoap.crypto.testsuite.vectors

import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.SignatureAlgorithm

/** What the key of an ML-KEM [seed] `d || z` makes of a [ciphertext]. */
internal class WycheproofDecapsulation(
    val name: String,
    val algorithm: KemAlgorithm,
    val seed: String,
    val ciphertext: String,
    val sharedSecret: String,
)

/**
 * A pure ML-DSA signature with an empty context by a [privateKey], which is the seed or the expanded key, deterministic
 * unless there is an [rnd].
 */
internal class WycheproofSigning(
    val name: String,
    val algorithm: SignatureAlgorithm,
    val privateKey: String,
    val message: String,
    val rnd: String?,
    val signatureSha256: String,
)
"""

(out / "WycheproofVectors.kt").write_text("\n".join([
    HEADER,
    listing("WYCHEPROOF_SEALINGS", "WycheproofSealing", "AES-CCM, AES-GCM and ChaCha20/Poly1305.", sealings) + "\n",
    listing("WYCHEPROOF_AGREEMENTS", "WycheproofAgreement",
            "ECDH, X25519 and X448, with points off the curve and of low order.", agreements) + "\n",
    listing("WYCHEPROOF_SIGNATURES", "WycheproofSignature", "ES256, ES384 and Ed25519.", signatures) + "\n",
]))
print(f"WycheproofVectors.kt: {len(sealings)} sealings, {len(agreements)} agreements, {len(signatures)} signatures")
(out / "WycheproofPostQuantumVectors.kt").write_text("\n".join([
    PQ_HEADER,
    listing("WYCHEPROOF_ML_KEM_DECAPSULATIONS", "WycheproofDecapsulation",
            "Ciphertexts that differ from the right one only after a zero byte.", decapsulations) + "\n",
    listing("WYCHEPROOF_ML_DSA_SIGNINGS", "WycheproofSigning",
            "Signatures that need a rare value or many rounds.", signings) + "\n",
    listing("WYCHEPROOF_ML_DSA_SIGNATURES", "WycheproofSignature",
            "Signatures that are only just wrong.", verdicts) + "\n",
]))
print(f"WycheproofPostQuantumVectors.kt: {len(decapsulations)} decapsulations, {len(signings)} signings, "
      f"{len(verdicts)} signatures")

PQ_KEYS_HEADER = f"""\
// Two private keys of Project Wycheproof's test vectors (https://github.com/C2SP/wycheproof, commit
// {commit}, testvectors_v1), changed in form only: chosen by
// tools/gen_wycheproof_vectors.py and written as Kotlin. Do not edit by hand.
{LICENSE}
package dev.kcoap.crypto.pq.vectors

import dev.kcoap.crypto.KeyType

/** An expanded [privateKey] (FIPS 204 Algorithm 24) that key generation cannot make. */
internal class MlDsaKeyOutOfRange(val name: String, val type: KeyType, val privateKey: String)
"""
(out_pq / "MlDsaKeysOutOfRange.kt").write_text("\n".join([
    PQ_KEYS_HEADER,
    listing("ML_DSA_KEYS_OUT_OF_RANGE", "MlDsaKeyOutOfRange", "One with s1 and one with s2 out of range.",
            keys_out_of_range) + "\n",
]))
print(f"MlDsaKeysOutOfRange.kt: {len(keys_out_of_range)} keys")
