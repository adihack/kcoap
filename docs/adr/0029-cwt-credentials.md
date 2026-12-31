# 0029. Tokens: the receiver's keys decide, and only validated claims authorize

Date: 2026-12-31. Status: accepted. Checklist rows foundations-x1, foundations-x2, edhoc-3 and edhoc-oscore-x5. Follows the
validators of [0014](0014-shared-crypto-blocks.md) and the revocation of [0019](0019-revocation.md).

## Context

EDHOC peers could be known by a key each or by a certificate. A fleet with small messages wants the third form of RFC 9528
§3.5: a CBOR Web Token (CWT, RFC 8392), in which an issuer signs a device's name and key. That needs COSE messages (RFC
9052), rules for a token, and an answer to what happens when it expires. RFC 9052 and RFC 8392 leave most of these to the
application: which algorithms are fine, whether `alg` has to be protected, whether a token needs an `exp` or an `aud`.

## Decision

- **The key fixes the algorithm.** `CoseSign1.verify` takes a public key, which has one signature algorithm. `CoseMac0.verify`
  and `CoseEncrypt0.decrypt` take the algorithm with the key. The message has to name that very one, in its protected bucket.
  So no list of allowed algorithms can be forgotten, and an HMAC keyed with a public key is refused before any cryptography.
- **`verify` and `decrypt` are the only way to the content.** Whoever has a payload has verified it.
- **An issuer is a name and a key.** `TrustedIssuers` takes the keys of the issuer that a token names, and never a key from
  the token. A name that is missing is not a wildcard.
- **What RFC 8392 leaves open is asked for:** `exp` and `aud`, unless the application says otherwise. The expected subject has
  no default, as with certificates: in a fleet with one issuer every device has a valid token, and one could pass for the
  gateway. A token that is not valid yet by `nbf` or `iat` is refused, which also catches a clock that was never set.
- **A validator answers `Trusted`, with the claims, or `Refused`**, as `CertificateValidator` does. An exception is a failed
  check and never trust.
- **`verifiedClaims` is not `claimsSet`.** `AuthenticationCredential.claimsSet` is what a CCS or CWT says, whoever wrote it.
  `verifiedClaims` is there only when a validator accepted the token in this session. It is null for a CCS and for a pinned
  token. An access policy on it fails closed.
- **A pinned token is trusted as it is**, without a look at its signature or times, as a pinned certificate is. A token that
  is only known, so that a peer can name it by its `kid`, is validated at each use.
- **The peer learns nothing from a refusal.** Every reason gets the error of a failed authentication, and the log has the
  reason, without text from the token. A token without a key, or one that cannot be read, is a malformed message instead.
- **A context ends with its credential where the server asks for it.** `ExpiringContexts` goes around a repository and does
  not find a context whose peer's credential has expired. `OscoreServer` asks for the context at each request and before
  each notification already (0019), so nothing else had to change.
- **A renewed token is a new credential.** Its bytes are CRED_x. Which tokens belong to one device is the application's to
  say, in `OneContextPerCredential(clientOf)`. That goes by the claims an issuer signed and not by the bytes, since the
  bearer can write into the unprotected headers and would be another client each time.
- **A subject belongs to its issuer.** With issuers of several names, `ExpectedSubject.named` has to say which one it
  means. Otherwise one issuer could name a device like the gateway of another.
- **An EDHOC client refuses its own key.** A node that is client and server and trusts its whole fleet would accept its own
  messages, sent back to it (RFC 9528 §9.2).

## Alternatives

- **A list of allowed algorithms.** Rejected: an application would copy it from an example, and the key says it already.
- **Accepting an unprotected `alg`**, which RFC 9052 §3.1 allows where it cannot be protected. Rejected: in these messages
  it always can. Six examples of the COSE Working Group are refused for it (`CoseVectorsTest`).
- **`ExpiringContexts` as the default of `EdhocServer`.** Rejected for now: it puts a wall clock into a server that works
  without one, and would end the contexts of pinned certificates past their notAfter, which nothing checked before.
- **Joining the contexts of a device by its subject by default.** Rejected: two issuers may give one name to two devices.
- **Reading times with a fraction.** Rejected: kcoap's CBOR has no floating-point numbers
  ([0017](0017-own-cbor.md)). A token that has one anywhere is refused, also in a claim that nobody here reads.
- **A cache of validated tokens.** Rejected: it would be state that peers create, to save one signature per handshake.

## Consequences

- Some messages that other libraries accept are refused: `alg` unprotected or missing, a token without `exp` or `aud`, one
  with an `iat` in the future, claims in the header (RFC 9597).
- What kcoap's CBOR does not read refuses the whole message, wherever it is: a floating-point value, an integer beyond
  2^63 - 1, a length that is left open, an integer or a length that is not in its shortest form. RFC 9052 §9 fixes only
  the encoding of what is signed, and RFC 8392 §3 has a receiver ignore a claim it does not know. This fails closed, and
  the issuer can write another encoding, so [0017](0017-own-cbor.md) stands.
- A countersignature is ignored, and refuses the message when `crit` names it. RFC 9052 §3.1 wants new implementations to
  understand it. Taking a critical parameter for checked that nobody checked would be worse.
- `CwtClaimsSet.confirmationKey` can be null, since a token needs no key outside of EDHOC.
- Nothing revokes a token before it expires but the application, in `ExpectedSubject` and in its access policy.
- Observations of a resource that does not change outlive the token until `CoapServer.recheckObservations()` is called.
- Not here: messages for several signers or recipients, tokens by reference, the ACE framework (RFC 9200) and C509.
