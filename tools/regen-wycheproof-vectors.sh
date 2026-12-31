#!/usr/bin/env bash
# Re-downloads Project Wycheproof's test vectors (pinned commit, Apache-2.0) and regenerates the subset of them that
# kcoap-crypto-testsuite replays through any backend, the ML-DSA keys that kcoap-crypto-pq refuses, and the HKDF-SHA-384
# cases of kcoap-crypto-default's tests.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
commit=cb2308fa39a7451e03405ef4796d62dc9924d82d
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for name in aes_ccm aes_gcm chacha20_poly1305 ecdh_secp256r1_ecpoint ecdh_secp384r1_ecpoint x25519 x448 \
  ecdsa_secp256r1_sha256_p1363 ecdsa_secp384r1_sha384_p1363 ed25519 hkdf_sha384 mlkem_512 mlkem_768 mlkem_1024 \
  mldsa_44_sign_seed mldsa_65_sign_seed mldsa_87_sign_seed mldsa_44_sign_noseed \
  mldsa_44_verify mldsa_65_verify mldsa_87_verify; do
  curl -sSfL --retry 3 "https://raw.githubusercontent.com/C2SP/wycheproof/${commit}/testvectors_v1/${name}_test.json" \
    -o "$work/${name}_test.json"
done
python3 -I "$here/gen_wycheproof_vectors.py" "$work" \
  "$here/../kcoap-crypto-testsuite/src/commonMain/kotlin/dev/kcoap/crypto/testsuite/vectors" \
  "$here/../kcoap-crypto-pq/src/commonTest/kotlin/dev/kcoap/crypto/pq/vectors" "$commit"
python3 -I "$here/gen_hkdf_vectors.py" "$work/hkdf_sha384_test.json" \
  "$here/../kcoap-crypto-default/src/commonTest/kotlin/dev/kcoap/crypto/vectors/HkdfSha384Vectors.kt" "$commit"
