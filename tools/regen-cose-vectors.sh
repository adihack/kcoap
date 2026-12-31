#!/usr/bin/env bash
# Re-downloads the COSE Working Group's examples (pinned commit, Unlicense), RFC 8392, RFC 9052 and RFC 9964, and
# regenerates the vectors of kcoap-cose's tests: the messages for one signer or recipient, and the tokens.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit=53c9d634333bb4f529d78f5980fffa2667ee2c12
out="$here/../kcoap-cose/src/commonTest/kotlin/dev/kcoap/cose/vectors"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/rfc" "$work/examples"
for rfc in 8392 9052 9964; do
  curl -sSfL --retry 3 "https://www.rfc-editor.org/rfc/rfc${rfc}.txt" -o "$work/rfc/rfc${rfc}.txt"
done
# All of them, so that the generator can say which ones it leaves out.
curl -sSfL --retry 3 "https://codeload.github.com/cose-wg/Examples/tar.gz/${commit}" -o "$work/examples.tar.gz"
tar -xzf "$work/examples.tar.gz" -C "$work/examples" --strip-components=1
python3 -I "$here/gen_cose_vectors.py" "$work/examples" "$work/rfc" "$out" "$commit"
