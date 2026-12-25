"""Extract a selection of Wycheproof's HKDF-SHA-384 cases (https://github.com/C2SP/wycheproof, Apache-2.0) into a
Kotlin test source: RFC 5869 has no example for SHA-384.

Usage: python3 -I gen_hkdf_vectors.py <hkdf_sha384_test.json> <output-kotlin-file> <wycheproof-commit>

The script computes each case again with Python's hashlib before it writes it.
"""
import hashlib
import hmac
import json
import sys
from pathlib import Path

doc, out, commit = json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2]), sys.argv[3]
assert doc["algorithm"] == "HKDF-SHA-384"
WIDTH = 96
# Every size of salt and output with a 16-byte key, long inputs and outputs, and salts that HMAC pads or hashes.
SELECTION = [*range(1, 21), 23, 70, 71, 72, *range(73, 84)]


def hkdf(ikm, salt, info, size):
    prk = hmac.digest(salt or bytes(48), ikm, hashlib.sha384)
    okm, block = b"", b""
    while len(okm) < size:
        block = hmac.digest(prk, block + info + bytes([len(okm) // 48 + 1]), hashlib.sha384)
        okm += block
    return prk, okm[:size]


def kotlin(value):
    pieces = [value[i:i + WIDTH] for i in range(0, len(value), WIDTH)] or [""]
    return " +\n            ".join(f'"{piece}"' for piece in pieces)


tests = {t["tcId"]: t for g in doc["testGroups"] for t in g["tests"]}
rows = []
for tc_id in SELECTION:
    t = tests[tc_id]
    assert t["result"] == "valid", tc_id
    prk, okm = hkdf(*(bytes.fromhex(t[f]) for f in ("ikm", "salt", "info")), t["size"])
    assert okm.hex() == t["okm"], tc_id
    rows += ["    HkdfVector(", f'        "tcId {tc_id}",', *(f"        {kotlin(t[f])}," for f in ("ikm", "salt", "info")),
             f"        {t['size']},", f"        {kotlin(prk.hex())},", f"        {kotlin(okm.hex())},", "    ),"]
out.write_text(f"""// Generated from Project Wycheproof (Apache-2.0) by gen_hkdf_vectors.py. Do not edit by hand.
package dev.kcoap.crypto.vectors

/**
 * HKDF with SHA-384, from hkdf_sha384_test.json at commit {commit}.
 * The file has only the output keying material; the script that made this source computed the pseudorandom keys.
 */
internal val HKDF_SHA384_VECTORS: List<HkdfVector> = listOf(
""" + "\n".join(rows) + "\n)\n")
print("hkdf-sha384", len(SELECTION))
