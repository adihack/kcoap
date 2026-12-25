"""Extract the KMAC256 samples of NIST SP 800-185 and a selection of the CAVP vectors of SHAKE256 into a Kotlin test
source.

Usage: python3 -I gen_keccak_vectors.py <KMAC_samples.txt> <dir-with-SHAKE256*.rsp> <output-kotlin-file>

KMAC_samples.txt is NIST's PDF through `pdftotext -layout`. Of the CAVP vectors only those stay whose message or output
ends next to a boundary of the 136-byte block, the shortest, and one of several blocks.
"""
import re
import sys
from pathlib import Path

kmac, cavp, out = Path(sys.argv[1]).read_text(), Path(sys.argv[2]), Path(sys.argv[3])
RATE = 136
WIDTH = 96


def hexbytes(s):
    return re.sub(r"[^0-9a-fA-F]", "", s).lower()


def block(body, label):
    """The hex value on the lines after `label`."""
    return hexbytes(re.search(re.escape(label) + r"\s*\n((?:\s*(?:[0-9A-F]{2} ?)+\n)+)", body).group(1))


samples = []
for m in re.finditer(r"Sample #(\d)\n(.*?)(?=Sample #\d\n|\Z)", kmac.replace("\f", ""), re.S):
    n, body = int(m.group(1)), m.group(2)
    if "Security Strength: 256-bits" not in body:
        continue
    customization = re.search(r'S \(as a character string\) is\s*\n\s*"(.*)"', body).group(1)
    if customization == "(null)":
        customization = ""
    v = dict(n=n, key=block(body, "Key is"), data=block(body, "Data is"), customization=customization,
             output=block(body, "Outval is"))
    for name, label in (("key", "Length of Key is"), ("data", "Length of data is"),
                        ("output", "Requested output length is")):
        bits = int(re.search(label + r" (\d+)-bits", body).group(1))
        assert 4 * len(v[name]) == bits, (n, name)
    # The sample shows the encoded S as well, which tells whether the text above was read correctly.
    encoded = block(body, "Encoded S")
    assert encoded == bytes([1, 8 * len(customization)]).hex() + customization.encode().hex(), (n, encoded)
    samples.append(v)
assert [v["n"] for v in samples] == [4, 5, 6], samples


def cases(file):
    """The [Len or Outputlen] = value groups of a CAVP response file: message, output."""
    text = (cavp / file).read_text()
    for body in re.split(r"\r?\n\r?\n", text):
        fields = dict(re.findall(r"^(\w+) = (\w+)\s*$", body, re.M))
        if "Output" not in fields or "Msg" not in fields:
            continue
        message = fields["Msg"][:int(fields["Len"]) // 4] if "Len" in fields else fields["Msg"]
        output = fields["Output"]
        if "Outputlen" in fields:
            assert 4 * len(output) == int(fields["Outputlen"]), body
        yield message, output


shakes, seen = [], set()
WANTED = [
    ("SHAKE256ShortMsg.rsp", 0, (0, 1, RATE - 1, RATE, RATE + 1, 2 * RATE - 1, 2 * RATE, 2 * RATE + 1)),
    ("SHAKE256LongMsg.rsp", 0, (273, 410)),
    ("SHAKE256VariableOut.rsp", 1, (2, RATE - 1, RATE, RATE + 1, 250)),
]
for file, part, sizes in WANTED:
    for case in cases(file):
        size = len(case[part]) // 2
        if size in sizes and (file, size) not in seen:
            seen.add((file, size))
            shakes.append((file[len("SHAKE256"):-len(".rsp")], *case))
print("kmac", [v["n"] for v in samples], "shake", [(f, len(m) // 2, len(o) // 2) for f, m, o in shakes])


def kotlin(value):
    pieces = [value[i:i + WIDTH] for i in range(0, len(value), WIDTH)] or [""]
    return " +\n            ".join(f'"{piece}"' for piece in pieces)


lines = ["""// Generated from NIST's files by gen_keccak_vectors.py. Do not edit by hand.
package dev.kcoap.crypto.vectors

internal class KmacVector(
    val name: String,
    val key: String,
    val data: String,
    val customization: String,
    val output: String,
)

internal class ShakeVector(val name: String, val message: String, val output: String)

/** The KMAC256 samples of NIST SP 800-185. */
internal val KMAC256_SAMPLES: List<KmacVector> = listOf("""]
for v in samples:
    lines += ["    KmacVector(", f'        "sample #{v["n"]}",', f"        {kotlin(v['key'])},",
              f"        {kotlin(v['data'])},", f'        "{v["customization"]}",', f"        {kotlin(v['output'])},",
              "    ),"]
lines += [")", "", "/** From NIST CAVP's byte-oriented SHA-3 test vectors: around the bounds of the 136-byte block. */",
          "internal val SHAKE256_VECTORS: List<ShakeVector> = listOf("]
for file, message, output in shakes:
    lines += ["    ShakeVector(", f'        "{file}, {len(message) // 2} to {len(output) // 2} bytes",',
              f"        {kotlin(message)},", f"        {kotlin(output)},", "    ),"]
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("\n".join(lines + [")"]) + "\n")
