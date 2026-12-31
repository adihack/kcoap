#!/usr/bin/env bash
# Re-downloads the COSE Working Group's examples (pinned commit, Unlicense), RFC 8392 and RFC 9052, and regenerates the
# vectors of kcoap-cose's tests: the messages for one signer or recipient, and the tokens.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit=53c9d634333bb4f529d78f5980fffa2667ee2c12
out="$here/../kcoap-cose/src/commonTest/kotlin/dev/kcoap/cose/vectors"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for rfc in 8392 9052; do
  curl -sSfL --retry 3 "https://www.rfc-editor.org/rfc/rfc${rfc}.txt" -o "$work/rfc${rfc}.txt"
done
python3 -I "$here/gen_cose_vectors.py" --list | while read -r example; do
  mkdir -p "$work/$(dirname "$example")"
  curl -sSfL --retry 3 "https://raw.githubusercontent.com/cose-wg/Examples/${commit}/${example}.json" \
    -o "$work/${example}.json" </dev/null
done
python3 -I "$here/gen_cose_vectors.py" "$work" "$out" "$commit"
