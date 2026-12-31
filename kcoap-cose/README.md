# kcoap-cose

COSE (RFC 9052 / 9053): signed, authenticated and encrypted messages for one signer or recipient, and the pieces
that OSCORE and EDHOC need.

- [Messages](#messages): `CoseSign1`, `CoseMac0` and `CoseEncrypt0`.
- `CoseStructures`: the structures that a signature, MAC or tag covers. OSCORE and EDHOC send no complete messages
  and use these alone.
- `CoseHeader`: header labels, including `kccs`, `kcwt`, `x5chain` and `x5t`.
- `CoseKey`: public OKP, EC2 and AKP (ML-DSA) keys, convertible to the raw form the crypto backend
  takes. An EC2 key on P-256 or P-384 may give y as a sign bit (RFC 9053 §7.1.1); kcoap-crypto's `Sec1`
  computes the coordinate.
  `CoseKey.fromCbor` refuses a key whose curve does not belong to its type, whose coordinates do not have the
  curve's length, or that names a parameter twice. `permitsVerification` and `permitsKeyAgreement` say what
  `key_ops` restricts it to, and `permitsAlgorithm` compares its `alg` with the algorithm in use, under the names of RFC
  9053 and those of RFC 9864.
- `CwtClaimsSet`: the CCS credential of EDHOC, keeping the exact received bytes. It is decoded with
  `CborStrictness.STRICT`. `issuer`, `audience`, `expirationTime`, `notBefore` and `issuedAt` are there to
  read; kcoap has no wall clock and **does not enforce them**. An application whose credentials expire checks
  `expirationTime` in its EDHOC `CredentialResolver`; the KDoc of `CwtClaimsSet` shows how.

## Messages

```kotlin
val bytes = CoseSign1.sign(payload, keys.privateKey, crypto).encode()
// On the other side, which knows the signer's public key, a CoseKey:
val payload = CoseSign1.decode(bytes).verify(publicKey, crypto)
```

`CoseMac0` and `CoseEncrypt0` work the same way with a shared key.

- **`verify` and `decrypt` are the only way to the content**, so whoever has it knows who made it.
- **The key decides on the algorithm, and never the message.** A message that names another one is refused, and so is one
  that names it in the unprotected bucket, where anybody could have changed it. RFC 9052 §3.1 leaves that open, so other
  libraries accept messages here that kcoap does not.
- Decoding is strict: a label that is there twice, also once in each bucket, an unknown `crit` parameter and another tag
  are refused. A caller that processes a critical parameter of its own passes its label in `understood`.
- Malformed bytes are a `CborException`. A message that can be read and does not verify is a `CoseException`, whose
  `reason` tells the cases apart. Both are a `KcoapException`.
- `externalAad`, and for `CoseSign1` and `CoseMac0` a detached payload, are supported.

| | Algorithms |
|---|---|
| `CoseSign1` | ES256 (P-256), ES384 (P-384), EdDSA (Ed25519), and ML-DSA-44, -65 and -87 with a backend that has them. ESP256, ESP384 and Ed25519, the names of RFC 9864, are accepted, and written when the headers name them. |
| `CoseMac0` | HMAC 256/64, 256/256 and 384/384, with a key as long as the hash |
| `CoseEncrypt0` | AES-GCM, AES-CCM and ChaCha20/Poly1305, as far as the backend has them |

Not implemented: messages for several signers or recipients (COSE_Sign, COSE_Mac, COSE_Encrypt), countersignatures,
detached ciphertexts, ES512, Ed448, HMAC 512/512, AES-MAC and symmetric COSE_Keys.

## Tests

Every example of the [COSE Working Group](https://github.com/cose-wg/Examples) for one signer or recipient, 56 with those
of RFC 9052 Appendix C: verified, recreated byte for byte where the algorithm allows it, or refused for the reason that
`CoseVectorsTest` names. RFC 8613 Appendix C (AAD) and RFC 9529 (credentials; its PK_R for the sign bit).
