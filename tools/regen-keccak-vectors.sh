#!/usr/bin/env bash
# Re-downloads NIST's KMAC samples and its SHA-3 and SHAKE vectors and regenerates their Kotlin test source. Needs pdftotext.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
nist="https://csrc.nist.gov/CSRC/media/Projects"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -sSfL --retry 3 "$nist/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf" -o "$work/kmac.pdf"
for name in shakebytetestvectors sha-3bytetestvectors; do
  curl -sSfL --retry 3 "$nist/Cryptographic-Algorithm-Validation-Program/documents/sha3/$name.zip" -o "$work/$name.zip"
done
pdftotext -layout "$work/kmac.pdf" "$work/kmac.txt"
mkdir "$work/cavp"
unzip -q "$work/shakebytetestvectors.zip" 'SHAKE*Msg.rsp' 'SHAKE*Out.rsp' -d "$work/cavp"
unzip -q "$work/sha-3bytetestvectors.zip" 'SHA3_256*Msg.rsp' 'SHA3_512*Msg.rsp' -d "$work/cavp"
python3 -I "$here/gen_keccak_vectors.py" "$work/kmac.txt" "$work/cavp" \
  "$here/../kcoap-crypto/src/commonTest/kotlin/dev/kcoap/crypto/vectors/KeccakVectors.kt"
