# kcoap-cose

COSE (RFC 9052 / 9053): signed, authenticated and encrypted messages for one signer or recipient, CBOR Web Tokens
(RFC 8392) on top of them, and the pieces that OSCORE and EDHOC need.

- [Messages](#messages): `CoseSign1`, `CoseMac0` and `CoseEncrypt0`.
- [Tokens](#tokens): `Cwt` issues them, `TrustedIssuers` validates them.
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
- `CwtClaimsSet`: the claims of a token, and on its own the CCS credential of EDHOC. It keeps the exact received
  bytes and is decoded with `CborStrictness.STRICT`. The class **does not enforce its claims**: for a token
  `TrustedIssuers` does, and for a CCS nobody. An application whose CCS credentials expire checks `expirationTime` in
  its EDHOC `CredentialResolver`; the KDoc of `CwtClaimsSet` shows how.

## Messages

```kotlin
val bytes = CoseSign1.sign(content, keys.privateKey, crypto).encode()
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
- **Some messages that RFC 9052 allows are not read.** It asks for one encoding of the structures that are signed (§9),
  and leaves that of the message open. kcoap wants integers and lengths in their shortest form and no length left open,
  in the whole message, and no floating-point value and no integer beyond 2^63 - 1 in a header, also in one that it
  would ignore ([ADR 0017](../docs/adr/0017-own-cbor.md)). A countersignature that is marked as critical (label 7) is
  refused, though §3.1 wants new implementations to understand it. One that is not is ignored.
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

## Tokens

A CBOR Web Token (CWT) is a claims set that an issuer signed: who somebody is, which key proves it, for whom the token
is and until when.

```kotlin
// The issuer, once for each device, whose public key it was given:
val claims = CwtClaimsSet(
    subject = "device-17", confirmationKey = devicePublicKey, issuer = "fleet.example",
    audience = listOf("gateway.example"), issuedAt = now, expirationTime = now + 30.days,
)
val token = Cwt.sign(claims, issuerKeys.privateKey, crypto).encode()

// The receiver, which knows the issuer's public key and no device:
val validator = TrustedIssuers(
    crypto,
    issuers = listOf(CwtIssuer("fleet.example", issuerPublicKey)),
    audience = "gateway.example",
    subject = ExpectedSubject { it.subject in inventory },
)
when (val answer = validator.validate(token)) {
    is CwtValidation.Trusted -> use(answer.claims)
    is CwtValidation.Refused -> log(answer.detail) // and nothing about it to the peer
}
```

A valid token is not yet its bearer's, since whoever saw it can present it. EDHOC has the bearer prove that it has the
key in the token ([kcoap-edhoc](../kcoap-edhoc/README.md)).

`TrustedIssuers` accepts a token when its signature verifies with a key of the issuer it names, it is for the audience,
the clock is before `exp` and not before `nbf` and `iat`, and the claims are those of the expected subject:

- **A token must say when it expires and for whom it is.** RFC 8392 leaves both open. `allowsNoExpiry` and
  `audience = null` are for issuers that write tokens without.
- **It is checked once**, when it is presented. A token that is revoked stays valid until it expires, unless
  `ExpectedSubject` refuses it, by its subject, or by its ID (`CwtClaimsSet.hasCwtId`) if the issuer writes one. So
  issue tokens for a short time.
- **Subjects are names of one issuer.** With issuers of several names, `ExpectedSubject.named` has to say whose subject
  it means, and a lambda of yours should look at `claims.issuer`, too.
- **Times are whole seconds.** RFC 8392 also allows a fraction, a floating-point value. kcoap reads none, and no integer
  beyond 2^63 - 1, no length that is left open and nothing in a longer form than needed
  ([ADR 0017](../docs/adr/0017-own-cbor.md)). It refuses a token that has one anywhere, also in a claim that RFC 8392 §3
  would have it ignore. Have the issuer write whole seconds.
- **A device needs a clock.** One that was never set believes that it is 1970, when no token has expired. It refuses
  tokens with an `iat`, which come from its future, and cannot tell with others, so have the issuer write `iat`. No RFC
  asks for that: where the issuer's clock is ahead, set `clockTolerance`.
- `CwtIssuer.withSharedKey` is for tokens with a MAC. Whoever can check these can issue them.
- Claims in the header (RFC 9597) are refused, and an encrypted token has to be decrypted first, with `CoseEncrypt0`.
- Claims that kcoap can read and does not know refuse nothing. They are in `CwtClaimsSet.otherClaims`.

Tokens come without a tag, with the tag of their COSE message, or with tag 61 around it. kcoap reads all three;
`encode(isTagged = false)`, `encode()` and `Cwt.tagged` write them.

## Tests

The examples of the [COSE Working Group](https://github.com/cose-wg/Examples) for one signer or recipient, 70 with those
of RFC 9052 Appendix C: verified, recreated byte for byte where the algorithm allows it, or refused for the reason that
`CoseVectorsTest` names. Six are left out: five tokens, which come from RFC 8392 itself, and a hash-based signature.

RFC 8392 Appendix A, every token (`Rfc8392VectorsTest`). RFC 9964 Appendix A.2, the messages with ML-DSA: read on every
target, and verified on the JVM only, with Bouncy Castle (`Rfc9964SignaturesTest`). RFC 8613 Appendix C (AAD) and RFC 9529
(credentials; its PK_R for the sign bit).

python-cwt 4.0.0 and pycose 1.1.0 read what kcoap writes, and the other way round: signed, MACed and encrypted tokens and
messages with the algorithms that both have. That was checked by hand once, on 2026-12-31, and no test repeats it.
