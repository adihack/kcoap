#!/usr/bin/env bash
# Re-downloads NIST's KMAC samples and SHAKE256 vectors and regenerates their Kotlin test source. Needs pdftotext.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
nist="https://csrc.nist.gov/CSRC/media/Projects"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -sSfL --retry 3 "$nist/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf" -o "$work/kmac.pdf"
curl -sSfL --retry 3 "$nist/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip" -o "$work/shake.zip"
pdftotext -layout "$work/kmac.pdf" "$work/kmac.txt"
mkdir "$work/shake"
unzip -q "$work/shake.zip" 'SHAKE256*.rsp' -d "$work/shake"
python3 -I "$here/gen_keccak_vectors.py" "$work/kmac.txt" "$work/shake" \
  "$here/../kcoap-crypto/src/commonTest/kotlin/dev/kcoap/crypto/vectors/KeccakVectors.kt"
