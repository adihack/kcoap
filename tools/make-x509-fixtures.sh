#!/usr/bin/env bash
# Makes the certificate chains that kcoap-crypto's path validation is tested with, using the OpenSSL on the PATH (3.5 or
# later). The keys are random, so the file changes on every run: this is no regen-*.sh, whose output check-vectors.sh
# compares with what is committed.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
TMPDIR="$(mktemp -d)"
export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT
python3 -I "$here/gen_x509_fixtures.py" \
  "$here/../kcoap-crypto/src/commonTest/kotlin/dev/kcoap/crypto/x509/OpensslFixtures.kt"
