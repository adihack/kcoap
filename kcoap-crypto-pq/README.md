# kcoap-crypto-pq

Post-quantum `CryptoBackend` in common Kotlin, for every target: ML-KEM (FIPS 203) and ML-DSA (FIPS 204), for the
EDHOC PQ cipher suites of draft-ietf-lake-pqsuites. With it EDHOC runs libedhoc's private suite -24 (ML-KEM-512 for the
ephemeral key exchange, ML-DSA-44 for signatures) on iOS, macOS, Linux, in browsers and on Node.js too, not only on the
JVM and Android.

It is kcoap's own implementation, on the Kotlin standard library and `kcoap-crypto`. **Nobody outside the project has
audited it.** Read [what it cannot promise](#side-channels) before you rely on it.

```kotlin
val crypto = PostQuantumCryptoBackend(classical = DefaultCryptoBackend())   // kcoap-crypto-default
val responder = crypto.generateKeyPair(KeyType.ML_KEM_512)
val sent = crypto.encapsulate(KemAlgorithm.ML_KEM_512, responder.publicKey)
val received = crypto.decapsulate(responder.privateKey, sent.ciphertext)   // same bytes as sent.sharedSecret()
sent.destroy()                                                              // overwrites the sender's copy
```

## Which module when

[`kcoap-crypto-bc`](../kcoap-crypto-bc/README.md) has the same algorithms from Bouncy Castle, for the JVM and Android.

| Where | Take | Why |
|---|---|---|
| A JVM server, an Android app | `kcoap-crypto-bc` | Bouncy Castle is faster and has many more users and reviewers. On Android it also adds X25519, Ed25519 and ChaCha20/Poly1305 |
| iOS, macOS, Linux native, browsers, Node.js | `kcoap-crypto-pq` | The only one there |
| Common code that should have one backend everywhere, or a JVM application that wants no Bouncy Castle | `kcoap-crypto-pq` | It runs on the JVM and Android too, and gives the same results |

Take one of the two, not one around the other: the outer one answers for ML-KEM and ML-DSA. The exception is an Android
app that wants this module's ML-KEM and ML-DSA and Bouncy Castle's X25519, Ed25519 and ChaCha20/Poly1305. It writes
`PostQuantumCryptoBackend(BouncyCastleCryptoBackend(DefaultCryptoBackend()))`. Keys have the same encodings in both
modules, so a server on one and a client on the other work together, and a stored key moves between them.

## What it does

`PostQuantumCryptoBackend(classical)` implements `generateKeyPair`, `importKeyPair`, `sign`, `verify`, `encapsulate` and
`decapsulate` for the ML-KEM and ML-DSA key types and delegates everything else (hashes, HMAC, AEADs, X25519, P-256,
Ed25519 and the rest) to `classical`. Its `supports` members answer yes for ML-KEM and ML-DSA and pass every other
question on ([ADR 0001](../docs/adr/0001-crypto-capabilities.md)), so EDHOC offers suite -24 with it.

```kotlin
dependencies {
    val kcoap = "0.2.0"                                       // the first with this module; one for every kcoap module
    implementation("dev.kcoap:kcoap-crypto-default:$kcoap")   // the classical algorithms, on cryptography-kotlin
    implementation("dev.kcoap:kcoap-crypto-pq:$kcoap")        // ML-KEM and ML-DSA
}
```

| Algorithm | Parameter sets | Spec |
|---|---|---|
| ML-KEM: KeyGen, Encaps, Decaps with implicit rejection | 512, 768, 1024 | FIPS 203 Algorithms 19-21 |
| ML-DSA: KeyGen, Sign (always hedged), Verify | 44, 65, 87 | FIPS 204 Algorithms 1-3 |

- ML-DSA is pure ML-DSA with an empty context string, as COSE uses it (RFC 9964 §5, ids -48/-49/-50).
- Input checks: the lengths of keys and ciphertexts, the modulus check of encapsulation keys (FIPS 203 §7.2), the hash
  check of decapsulation keys (§7.3), and the encoding of an ML-DSA signature with its hint (FIPS 204 Algorithm 21). A
  tampered ciphertext of the right length is not an error: it decapsulates to the implicit-rejection secret
  `J(z || c)`, so the failure shows up when the derived keys are used.
- `verify` returns false for a wrong or malformed signature and throws only for a public key of the wrong length, as
  every `CryptoBackend` does. FIPS 204 §3.6.2 has false for that, too.
- All randomness (`d || z`, `m`, `ξ`, `rnd`) comes from `classical.randomBytes` and is wiped after use, so a backend with
  fixed random bytes replays known-answer vectors. A random source that returns the wrong number of bytes is rejected.
- The backend has no state: any number of threads may use one. An operation does not suspend while it computes, so in a
  browser it blocks the page for the time [below](#speed).

## Key encodings

| | Public key | Generated private key | Accepted by `importKeyPair` |
|---|---|---|---|
| ML-KEM-512 / 768 / 1024 | encapsulation key `ek`, 800 / 1184 / 1568 bytes | seed `d \|\| z`, 64 bytes | seed, or expanded `dk` of 1632 / 2400 / 3168 bytes |
| ML-DSA-44 / 65 / 87 | `pk`, 1312 / 1952 / 2592 bytes | seed `ξ`, 32 bytes | seed, or expanded `sk` of 2560 / 4032 / 4896 bytes |

They are those of the standards and of `kcoap-crypto-bc`. A generated key holds the seed, which is small and determines
the whole key; every operation expands it again. An imported key stays in the encoding it was given. Prefer the seed:
RFC 9964 §4 knows no other form of an ML-DSA key.

An expanded key is checked in all its parts, which FIPS 203 §7.1 and FIPS 204 leave to its owner: that it belongs to the
public key, that its secret values are in range, and that its parts belong together. An ML-DSA key is checked again for
each signature, since a signature made with a damaged key can give the key away. Only a wrong `z` of ML-KEM or `K` of
ML-DSA goes unnoticed: both are random values that nothing else in the key depends on.

## Side channels

What the code does:

- **No branch, no array index and no division or remainder depends on a secret**, but for the two places below.
  Compression in ML-KEM and decomposition in ML-DSA multiply by a rounded reciprocal instead of dividing, which is what
  KyberSlash made use of elsewhere. Message bits and the choice between the shared secret and the rejection secret go
  through masks made of whole integers, not through a condition that a compiler could turn into a branch, as happened
  to the C reference code of ML-KEM (Clangover).
- **The re-encrypted ciphertext is compared to the end.** Whether it was the right one stays a number, which becomes the
  mask of that choice, and is never a condition.
- **Secrets are overwritten** when an operation ends, whether it succeeded or not: seeds, expanded keys, polynomials,
  the state of the hash functions, and the rejected rounds of a signature. So is what a verification computes, since a
  message or a signature may be confidential (FIPS 204 §3.6.3). Public matrices are not.

The two places where time or memory access does depend on something that comes from a secret, and why they are there:

1. **Rejection sampling of the ML-DSA key** (`RejBoundedPoly`, FIPS 204 Algorithm 31) draws half bytes from a hash of the
   seed and drops those that are out of range. *Which* it dropped shows in how the rest is moved together. That says
   nothing of the half bytes it kept, which are the key. It has no branch on the value of a half byte.
2. **The challenge of a signing round** (`SampleInBall`, Algorithm 29) uses positions from the commitment hash as array
   indices. For the round that succeeds the hash is part of the signature. For a rejected one nobody publishes it, but
   somebody could read the positions from the cache. The authors of Dilithium, which became ML-DSA, allow this in their
   own code (§5.5 of their
   [specification](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf), round 3): the
   challenge tells nothing about the key as long as the hash behaves like a random oracle and the commitment `w1` is hard
   to guess. This holds for the challenge alone. Who also learns the response `z` of enough rejected rounds can compute
   the key. Here no branch and no index depends on `z`, and it is wiped. On a microcontroller both were read from the
   power consumption ([Zhou et al., 2025](https://eprint.iacr.org/2025/214), after
   [Karabulut et al., 2021](https://eprint.iacr.org/2022/494), who read the signs of rejected challenges).

How many rounds a signature takes, and which check a round failed, shows too. With hedged signing that comes from fresh
randomness and not from the key
([draft-connolly-cfrg-ml-dsa-security-considerations](https://datatracker.ietf.org/doc/draft-connolly-cfrg-ml-dsa-security-considerations/) §3.2.2).
FIPS 204 says nothing about the two places above. The argument for the second is that of Dilithium's authors. The one for
the first is the project's own, and nobody outside has checked it.

**`verify` is not in constant time.** Its branches, array indices and divisions depend on the message, the signature and
the public key, never on a private key. In EDHOC the signature and the credential of the peer travel encrypted, so
somebody who can watch a verification that closely may learn something about them.

What common Kotlin cannot promise:

- **What the compiler makes of it.** HotSpot, ART, V8, JavaScriptCore and LLVM may turn masks into branches, and which
  they do changes with their versions. The release code for Linux on x86-64 was looked at once, as
  [described below](#machine-code). The code that a just-in-time compiler makes was not, nor that for ARM. No timing
  measurements were made on any target.
- **That a secret is gone.** A garbage collector may move an array and leave the old copy behind, values pass through
  registers and the stack, and nothing here can lock memory or keep it out of a core dump or a swap file.
- **Faults and physical attacks.** Nothing defends against somebody who measures power or emissions, or who makes a
  processor miscompute. Hedged signing (FIPS 204 §3.4) helps against some of it.

Where that is not enough, keep the key in hardware or use an implementation made for your platform, behind a
`CryptoBackend` of your own.

### Machine code

On 2026-12-31 every instruction of single operations was recorded in a release program for Linux on x86-64, built with
Kotlin 2.5.0, with new random keys each time. A first recording showed that LLVM had made a branch of the choice between
the shared secret and the rejection secret, although the source had none. The mask is read from a volatile field since.
The code as it is now was recorded again, with the address in memory that each instruction used:

- **ML-KEM, all three sets**: four key generations, four encapsulations and six decapsulations of each, half of the
  latter of a changed ciphertext. For one parameter set each operation ran the same instructions with the same
  addresses every time.
- **ML-DSA**: five signatures with ML-DSA-44, three with ML-DSA-65 and three with ML-DSA-87, of one to seven rounds, and
  three key generations with ML-DSA-44. All rejected rounds of a parameter set ran the same instructions with the same
  addresses. The signatures differed in the number of rounds, in the rejection sampling of the key, and in writing the
  hint, which is part of the signature.
- The only divisions in the module's machine code are in the expansion of the public matrix and in the verification of a
  signature.

Left out of the comparison were the sampling of the matrix, which is public, and `SampleInBall`. The threads of the
garbage collector were stopped, and reading the system's clock took a few instructions more or less. Every rejected
round had failed the check of line 23 of Algorithm 7. One that fails the check of the hint after it is rare, runs
longer, and was not recorded. No test repeats any of this, so another compiler version can undo it unnoticed.

## Speed

Milliseconds for one operation once the code is warm, on one core of an Intel Core i9-13980HX that was also building other
things. Take them as orders of magnitude:

| | JVM 21 | Linux native, release | js on Node.js 24 | wasmJs on Node.js 26 |
|---|---|---|---|---|
| ML-KEM-512: generate / encapsulate / decapsulate | 0.1 / 0.1 / 0.3 | 0.1 / 0.1 / 0.3 | 0.3 / 0.3 / 0.6 | 0.3 / 0.2 / 0.5 |
| ML-KEM-1024: generate / encapsulate / decapsulate | 0.2 / 0.2 / 0.3 | 0.2 / 0.2 / 0.5 | 0.3 / 0.3 / 0.7 | 0.3 / 0.4 / 0.8 |
| ML-DSA-44: generate / sign / verify | 0.4 / 1.4 / 0.5 | 0.4 / 1.9 / 0.5 | 0.8 / 5 / 1 | 0.8 / 3.5 / 0.9 |
| ML-DSA-87: generate / sign / verify | 0.6 / 1.6 / 0.7 | 1 / 2.4 / 0.8 | 1.4 / 5 / 1.4 | 1.1 / 4 / 1.3 |

- Signing is an average: the number of rounds varies, and with it the time, several times over.
- The first operations take longer, until the code is compiled: 1 to 5 ms, and up to 30 ms for a signature in js.
- Bouncy Castle took about half to two thirds of the time on the same JVM.
- The Wasm code was measured without Binaryen, which a production build runs over it. Phones, Apple's targets and browsers
  were not measured.

## Not in it

- HashML-DSA, context strings and deterministic signing: `CryptoBackend` has no operation for them, and COSE uses none.
- SLH-DSA (FIPS 205) and hybrids with a classical algorithm.
- A FIPS validation. The vectors are NIST's, but no laboratory has tested the module.
- Platform implementations: JDK 24, OpenSSL 3.5 and CryptoKit have some of the parameter sets, and WebCrypto may get
  them. This module does not look for them.

## Verified by

The common tests are made for every target, and CI runs them there. On 2026-12-31, before CI had run them for the first
time, they had passed on the JVM, on Linux (on x64, and for ARM in an emulator), on Node.js and in Firefox (js and
wasmJs), and on an emulator of Android 16, but had not run on Apple's targets, in Chrome or on older Android
([kmp-8](../docs/checklist.md#kotlin-multiplatform) has the present state).

- The conformance suites of [kcoap-crypto-testsuite](../kcoap-crypto-testsuite/README.md) on every target: the capability
  contract, the hostile inputs, NIST's ACVP vectors, and Project Wycheproof's cases for the values that turn up too
  rarely for random tests, such as a coefficient exactly at a bound.
- **Accumulated vectors** (`AccumulatedVectorsTest`): one digest over many operations with inputs from a SHAKE128 stream.
  100 of each parameter set on every target, 10,000 of ML-KEM-768 and ML-DSA-44 on the JVM. The digests are those of
  [CCTV](https://github.com/C2SP/CCTV) for ML-DSA and of Go's `crypto/mlkem` for ML-KEM-768; those of ML-KEM-512 and
  1024 come from Bouncy Castle. The 10,000 operations of ML-DSA-65 and 87 run only when `-Pkcoap.fuzz` is set, to any
  number, as the nightly workflow does.
- **Bouncy Castle** on the JVM (`BouncyCastleDifferentialTest`): 1,000 rounds for each ML-KEM set and 500 for each
  ML-DSA set, each with random keys of its own, the same in every run. Each side generates, encapsulates and signs for
  the other, and expanded keys, ciphertexts, secrets and signatures are compared byte for byte. Then a bit of a public
  key, ciphertext or signature is changed, and both must do the same with it.
- **Every value** where there are few enough: rounding and compression of all 3,329 coefficients of ML-KEM, on every
  target, and the decomposition of all 8,380,417 of ML-DSA on the JVM (`DecompositionOfEveryValueTest`). Tests of the
  number-theoretic transforms, hints and samplers against plain versions of the standard's formulas.
- **EDHOC**: suite -24 with this backend on both sides on every target (`PostQuantumHandshakeTest`,
  `PostQuantumCombinedFlowTest`), with Bouncy Castle on the other side on the JVM, and live against libedhoc, whose
  ML-KEM and ML-DSA are liboqs's, in both roles.
- Every refused input, damaged expanded keys part by part, the wiping of drawn randomness and of the buffers of an
  operation (`SecretsTest`), and one backend on many threads.

```bash
./gradlew :kcoap-crypto-pq:allTests
./gradlew :kcoap-crypto-pq:jvmTest -Pkcoap.fuzz=1 --tests '*AccumulatedVectorsJvmTest*'   # 30,000 signatures, 90 s
```
