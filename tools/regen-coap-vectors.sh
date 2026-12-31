#!/usr/bin/env bash
# Re-downloads the RFCs of CoAP itself and regenerates the Kotlin sources with their example messages.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for rfc in 7252 7641 7959 8323; do
  curl -sSfL --retry 3 "https://www.rfc-editor.org/rfc/rfc${rfc}.txt" -o "$work/rfc${rfc}.txt"
done
python3 -I "$here/gen_coap_vectors.py" "$work" \
  "$here/../kcoap-coap-message/src/commonTest/kotlin/dev/kcoap/coap/vectors/MessageExamples.kt" \
  "$here/../kcoap-coap/src/commonTest/kotlin/dev/kcoap/coap/vectors/BlockwiseExamples.kt"
