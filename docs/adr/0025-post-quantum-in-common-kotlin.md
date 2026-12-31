# 0025. Post-quantum algorithms in common Kotlin

Date: 2026-12-31. Status: accepted. Milestone E3 of the [roadmap](../roadmap.md); checklist row kmp-8.

## Context

EDHOC's suite -24 needs ML-KEM-512 (FIPS 203) and ML-DSA-44 (FIPS 204). kcoap had them on the JVM and Android only, from
Bouncy Castle in `kcoap-crypto-bc`. kcoap takes cryptography from the platform where it can
([ADR 0014](0014-shared-crypto-blocks.md) lists what it computes itself), and here it cannot:

| Platform | What it has |
|---|---|
| CryptoKit (iOS 26, macOS 26) | ML-KEM-768 and 1024, ML-DSA-65 and 87: not the two sets of suite -24 |
| WebCrypto | nothing in the standard; a draft, *Modern Algorithms in the Web Cryptography API*, adds them |
| OpenSSL | all of them from 3.5 on. cryptography-kotlin 0.6.0 links 3.6 on Linux but has no interface to them |
| JDK | all of them from 24 on; kcoap supports Java 17 |
| Bouncy Castle | all of them, on the JVM and Android |

An implementation of one's own is a risk: these algorithms are young, and their first implementations leaked keys
through the time of a division (KyberSlash) and through a branch that a compiler added (Clangover).

## Decision

- **A module of its own, `kcoap-crypto-pq`**, in common Kotlin for every target. `PostQuantumCryptoBackend(classical)`
  adds the algorithms to a classical backend by delegation ([ADR 0002](0002-delegation-not-subclassing.md)), as
  `kcoap-crypto-bc` does, and with the same key encodings. An application that does not want post-quantum has none of
  the code.
- **`kcoap-crypto-bc` stays, and stays the advice for the JVM and Android.** Bouncy Castle has more users and more
  reviewers, and is faster. Nothing chooses between the two at run time: the application names one.
- **Arithmetic on `Int` only.** Kotlin/JS computes a `Long` slowly, so products are split or reduced as Montgomery,
  Barrett and Shoup do it, and Keccak works on halves of its words. The code is the same on every target.
- **No branch, array index or division depends on a secret**, with two exceptions that the
  [README](../../kcoap-crypto-pq/README.md#side-channels) explains. It also says what common Kotlin cannot promise, that
  the argument for one of the two is the project's own and not that of Dilithium's authors, and that nobody outside has
  audited the module.
- **ML-DSA signing is hedged, without a switch.** FIPS 204 §3.4 prefers it, and it makes attacks by faults harder.
  `kcoap-crypto-bc` keeps its switch for deterministic signatures.
- **An expanded private key is checked in all its parts, and an ML-DSA one again for each signature.** FIPS leaves it to
  the owner. It costs about a key generation, and a signature with a damaged key can give the key away. Generated keys
  are seeds, which cannot be inconsistent.
- **Tests need a second opinion.** NIST's vectors hold for few inputs. So the module is compared with Bouncy Castle in
  thousands of random operations, with digests that others published over 10,000 operations (for ML-KEM-768 and the
  three sets of ML-DSA), and with Project Wycheproof's cases for rare values, which now belong to the conformance suite
  for every backend.

What else was considered: platform APIs behind the same capability questions, which would need this module all the same
for suite -24 on Apple and in browsers; a binding of liboqs or mlkem-native, which has assembly and formal proofs but
needs a native build for each target and helps neither js nor wasmJs without a WebAssembly build of its own; and only
ML-DSA verification first, as the roadmap had it, which would not have run a handshake.

## Consequences

- Suite -24 is there on every target. Its tests between two kcoap peers are common code. By the date above they had
  passed on the JVM, Linux, Node.js, Firefox and Android 16, and not yet run on Apple's targets, in Chrome and on older
  Android. On the JVM it is tested against libedhoc.
- About 1,500 lines of cryptography are kcoap's to keep correct and to keep free of side channels. A new version of a
  compiler can break the second without a test failing. What the Linux compiler made of the code was looked at once
  (README), and it had to be: LLVM had turned the choice between the shared secret and the rejection secret into a
  branch.
- Somebody who needs more than this can do without the module: `CryptoBackend` is the seam for hardware, a platform API
  or a verified library.
