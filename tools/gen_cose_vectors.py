"""Extract the COSE_Sign1, COSE_Mac0 and COSE_Encrypt0 messages of the COSE Working Group's examples
(https://github.com/cose-wg/Examples, Unlicense) and the tokens of RFC 8392 Appendix A into Kotlin test sources.

Usage: python3 -I gen_cose_vectors.py --list
       python3 -I gen_cose_vectors.py <dir-with-examples-and-rfc-txt> <output-kotlin-dir> <examples-commit>

The first form lists the examples that the second one reads, for regen-cose-vectors.sh to download.
"""
import base64
import json
import re
import sys
from pathlib import Path

EXAMPLES = [
    *(f"sign1-tests/sign-{n}" for n in ("pass-01", "pass-02", "pass-03", *(f"fail-0{i}" for i in (1, 2, 3, 4, 6, 7)))),
    *(f"ecdsa-examples/ecdsa-sig-0{i}" for i in range(1, 5)),
    *(f"eddsa-examples/eddsa-sig-0{i}" for i in (1, 2)),
    "RFC8152/Appendix_C_2_1",
    "mac0-tests/HMac-01",
    *(f"mac0-tests/mac-{n}" for n in ("pass-01", "pass-02", "pass-03", *(f"fail-0{i}" for i in (1, 2, 3, 4, 6, 7)))),
    *(f"hmac-examples/HMac-enc-0{i}" for i in range(1, 6)),
    "RFC8152/Appendix_C_6_1",
    "encrypted-tests/aes-gcm-01",
    *(f"encrypted-tests/enc-{n}" for n in ("pass-01", "pass-02", "pass-03", *(f"fail-0{i}" for i in (1, 2, 3, 4, 6, 7)))),
    *(f"aes-gcm-examples/aes-gcm-enc-0{i}" for i in range(1, 5)),
    *(f"aes-ccm-examples/aes-ccm-enc-0{i}" for i in range(1, 9)),
    "RFC8152/Appendix_C_4_1",
    "RFC8152/Appendix_C_4_2",
]
# The examples of RFC 8152 that RFC 9052, which replaces it, still has (C.2.1, C.4.1, C.4.2, C.6.1).
IN_RFC_9052 = [e for e in EXAMPLES if e.startswith("RFC8152/")]
CONTENT = "This is the content."
WIDTH = 96

if sys.argv[1] == "--list":
    print("\n".join(EXAMPLES))
    sys.exit()
src, out, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]


def base64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).hex()


def field(key, name):
    """A parameter of a key, which is base64url in most examples and hexadecimal in some."""
    return key[name + "_hex"].lower() if name + "_hex" in key else base64url(key[name])


def cbor_bytes(value):
    size = len(value) // 2
    assert size < 256
    return (f"{0x40 + size:02x}" if size < 24 else f"58{size:02x}") + value


def cose_key(key):
    """The public key as a COSE_Key: { 1: kty, -1: crv, -2: x, -3: y }."""
    curve = {"P-256": 1, "P-384": 2, "P-521": 3, "Ed25519": 6, "Ed448": 7}[key["crv"]]
    x = "21" + cbor_bytes(field(key, "x"))
    if key["kty"] == "OKP":
        return f"a3010120{curve:02x}{x}"
    assert key["kty"] == "EC"
    return f"a4010220{curve:02x}{x}22{cbor_bytes(field(key, 'y'))}"


def kotlin(value):
    pieces = [value[i:i + WIDTH] for i in range(0, len(value), WIDTH)] or [""]
    return " +\n            ".join(f'"{piece}"' for piece in pieces)


def example(name):
    doc = json.loads((src / f"{name}.json").read_text())
    given, steps = doc["input"], doc["intermediates"]
    assert given["plaintext"] == CONTENT, name
    kind = next(k for k in ("sign0", "mac0", "encrypted") if k in given)
    message = given[kind]
    if kind == "sign0":
        key, private, structure = cose_key(message["key"]), field(message["key"], "d"), steps["ToBeSign_hex"]
    else:
        assert len(message["recipients"]) == 1, name
        key, private, structure = steps["CEK_hex"], "", steps["AAD_hex" if kind == "encrypted" else "ToMac_hex"]
    context_iv = message.get("unsent", {}).get("IV_hex", "")
    if context_iv:
        # The example has the nonce that comes out. (The prefix that RFC 9052 C.4.2 prints, 89F52F65A1C580933B52, does
        # not decrypt its message; the nonce of the example does.)
        assert name == "RFC8152/Appendix_C_4_2"
        partial = message["unprotected"]["partialIV_hex"]
        assert context_iv.endswith(partial)
        context_iv = context_iv[:-len(partial)] + "0" * len(partial)
    values = [doc["output"]["cbor"], message.get("external", ""), structure, key, private, context_iv]
    fails = str(bool(doc.get("fail"))).lower()
    return kind, "\n".join([
        "    CoseExample(", f'        "{name}", mustFail = {fails},', *(f"        {kotlin(v.lower())}," for v in values),
        "    ),",
    ])


def strip_pages(text):
    return "\n".join(
        line for line in text.splitlines() if "\f" not in line and not re.match(r"^(RFC \d+ |\S.*\[Page \d+\]$)", line)
    )


def compact(text):
    return re.sub(r"\s", "", text).lower()


# The RFC gives its examples in diagnostic notation only: each byte string of the message has to be there, in
# hexadecimal or as the text it is. The first one is the protected bucket, which the RFC writes as a map.
appendix = compact(strip_pages((src / "rfc9052.txt").read_text()))
for name in IN_RFC_9052:
    diagnostic = json.loads((src / f"{name}.json").read_text())["output"]["cbor_diag"]
    for value in re.findall(r"h'([0-9A-Fa-f]*)'", diagnostic)[1:]:
        assert value.lower() in appendix or compact(bytes.fromhex(value).decode()) in appendix, (name, value)

rows = {"sign0": [], "mac0": [], "encrypted": []}
for name in EXAMPLES:
    kind, row = example(name)
    rows[kind].append(row)
lists = "\n".join(
    f"\ninternal val {name}: List<CoseExample> = listOf(\n" + "\n".join(rows[kind]) + "\n)"
    for name, kind in [("SIGN1_EXAMPLES", "sign0"), ("MAC0_EXAMPLES", "mac0"), ("ENCRYPT0_EXAMPLES", "encrypted")]
)
(out / "CoseExamples.kt").write_text(f"""// Generated from the COSE Working Group's examples (Unlicense) by gen_cose_vectors.py. Do not edit by hand.
package dev.kcoap.cose.vectors

/**
 * One message of https://github.com/cose-wg/Examples at commit {commit}, in hexadecimal.
 * Those below RFC8152/ are in RFC 9052 Appendix C too, by the same numbers.
 *
 * @property name directory and file of the example.
 * @property mustFail whether the example is one that a receiver has to refuse.
 * @property structure the Sig_structure, MAC_structure or Enc_structure of the message before it was damaged.
 * @property key the shared key, or the signer's public key as a COSE_Key.
 * @property privateKey the signer's, or empty.
 * @property contextIv what both sides know of the nonce when the message has a Partial IV, or empty.
 */
internal class CoseExample(
    val name: String,
    val mustFail: Boolean,
    val message: String,
    val externalAad: String,
    val structure: String,
    val key: String,
    val privateKey: String,
    val contextIv: String,
) {{
    override fun toString(): String = name
}}

/** The payload or plaintext of every example. */
internal const val EXAMPLE_CONTENT: String = "{CONTENT}"
{lists}
""")

# ---------------------------------------------------------------- RFC 8392 Appendix A
text = strip_pages((src / "rfc8392.txt").read_text())
FIGURES = [
    ("CLAIMS", 2, "A.1: a claims set with all seven claims, the payload of A.3 to A.6."),
    ("KEY_128", 4, "A.2.1: the COSE_Key of the 128-bit symmetric key."),
    ("KEY_256", 6, "A.2.2: the COSE_Key of the 256-bit symmetric key."),
    ("KEY_ECDSA", 8, "A.2.3: the COSE_Key of the P-256 key, private part included."),
    ("SIGNED", 10, "A.3: signed, with the tag of COSE_Sign1."),
    ("MACED", 12, "A.4: with a MAC, and with tag 61 around the tag of COSE_Mac0."),
    ("ENCRYPTED", 14, "A.5: encrypted, with the tag of COSE_Encrypt0."),
    ("NESTED", 16, "A.6: SIGNED, encrypted."),
    ("FRACTIONAL", 18, "A.7: with a MAC, and an iat claim of 1443944944.5."),
]
values = []
for name, number, description in FIGURES:
    block = re.search(rf"\n\n((?: {{3}}[0-9a-f]+\n)+)\n+ +Figure {number}: .* as Hex String\n", text)
    value = re.sub(r"\s", "", block.group(1))
    assert len(value) % 2 == 0, name
    pieces = kotlin(value).replace("\n            ", "\n        ")
    values.append(f"    /** {description} */\n    const val {name}: String =\n        {pieces}")
(out / "Rfc8392Vectors.kt").write_text("""// Generated from the text of RFC 8392 by gen_cose_vectors.py. Do not edit by hand.
package dev.kcoap.cose.vectors

/** The examples of RFC 8392 Appendix A, in hexadecimal. */
internal object Rfc8392Vectors {
""" + "\n\n".join(values) + "\n}\n")
print("cose", {k: len(v) for k, v in rows.items()}, "rfc8392", len(values))
