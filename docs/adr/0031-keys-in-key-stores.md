# 0031. Keys in key stores: one decorator, and keys that compute

Date: 2027-01-02. Status: accepted. Checklist rows foundations-5 and kmp-4, roadmap item E7. Builds on the capabilities of
[0001](0001-crypto-capabilities.md) and the delegation of [0002](0002-delegation-not-subclassing.md).

## Context

A device's long-term key belongs into a store that does not give it out. `PrivateKey` was an opaque handle from the start, and
the README of kcoap-crypto showed how to write the decorator. So every application wrote the same one, and had to find out by
itself that JCA signs in DER, that the Android KeyStore takes its signatures from another provider than its keys, or that a
store computes with a peer's point that is not on the curve.

The stores have little in common but that: Android's and PKCS#11's are JCA providers, Apple's hands out a `SecKey`, a browser a
`CryptoKey`. How a key is made, what unlocks it and under which name it is kept differs in all of them.

## Decision

- **One module for every platform, kcoap-crypto-keystore**, and not one per store. A target has one kind of store handle, so the
  module holds one class per source set, and no application gets another platform's code with it.
- **The key computes, and the decorator only asks it.** `StoredPrivateKey` has `sign` and `keyAgreement`;
  `KeyStoreCryptoBackend` calls them and sends everything else to the software backend. One backend then serves several stores,
  and a store of an application's own is one subclass, not another decorator around the first.
- **The decorator checks what goes in and what comes out**, once for all stores: the peer's point or key length, the length of
  the signature and the secret, the secret of zeros (RFC 7748 §6.1).
- **`supports` is the software backend's answer.** Nothing asks a store, where a probe could leave a key behind or open a
  dialog. The software verifies what the peer signs, so an algorithm that it lacks is of no use even if the store has it.
- **A store's failure is a `StoredKeyException`** with the platform's own error as its cause, never
  `UnsupportedAlgorithmException`: that one says that the backend lacks an algorithm, and would contradict `supports`.
- **Making, finding and deleting keys stays with the application**, and so do the access control and the alias. Only WebCrypto
  has a function for new keys, since there is nothing to decide there but that the key is not extractable. `destroy()` does
  nothing to a stored key.
- **No `decapsulate`.** EDHOC uses KEM keys for one handshake, and those are in memory.

## Consequences

- The same contract test runs on every store, EDHOC handshakes included: SoftHSM for PKCS#11, Android emulators, `SecKey`s in
  memory on Apple's systems, Node.js and browsers. None of these is hardware. The Secure Enclave, a phone's KeyStore and a real
  token take the same calls and are still to be tried.
- SoftHSM's library runs inside the test's process, so it cannot come from a container as the other peers of the cross-tests
  do. Who runs `scripts/test interop` installs the package `softhsm2`.
- Calls into a store block a thread of `Dispatchers.IO`, for a key with a fingerprint as long as the user takes. A server whose
  key is in a slow token makes that many handshakes at once as the token allows, and no more.
