# kcoap-crypto-default

The default `CryptoBackend`, on [cryptography-kotlin](https://github.com/whyoleg/cryptography-kotlin)
0.6: one common-code implementation over whatever provider the platform has.

| Target | Provider |
|---|---|
| `jvm` (servers, Android) | JCA (the JDK's own providers, or the device's, which [lack Ed25519, and X25519 before Android 16](../docs/platforms.md#algorithms-and-edhoc-suites-per-target)) |
| iOS, macOS | CryptoKit and CommonCrypto |
| `linuxX64`, `linuxArm64` | OpenSSL 3 (prebuilt, linked in) |
| `js`, `wasmJs` (browsers, Node.js) | WebCrypto |

On Linux the OpenSSL in your program reads the system's `/etc/ssl/openssl.cnf` if there is one. Where that file allows FIPS
algorithms only, `supports` says no to everything but SHAKE256, and OSCORE and EDHOC fail. Start the program with
`OPENSSL_CONF=/dev/null` in its environment there.

**ES384 on Linux has a small timing leak**, CVE-2026-54872, which can in theory give a P-384 key that signs away. It is not
fixed yet. Sign with a P-256 or Ed25519 key there if somebody could time the signatures very exactly
([what it is, and why ES384 is still offered](../SECURITY.md#not-fixed-es384-signatures-on-linux-native)).

```kotlin
val crypto = DefaultCryptoBackend()
// A durable SequenceNumberStore for pre-shared keys: see kcoap-oscore/README.md.
val context = SecurityContext.derive(parameters, crypto, sequenceStore)
if (!crypto.supports(AeadAlgorithm.CHACHA20_POLY1305)) { /* offer another AEAD */ }
```

## What it implements

SHA-256, SHA-384, SHAKE256 (common code), HMAC, AES-CCM (common code on the provider's AES block),
AES-GCM, ChaCha20/Poly1305, X25519, X448, Ed25519, and ECDH and ECDSA on P-256 and P-384, with raw key
encodings as `KeyType` documents them. Post-quantum algorithms are in
[`kcoap-crypto-pq`](../kcoap-crypto-pq/README.md) for every target and in
[`kcoap-crypto-bc`](../kcoap-crypto-bc/README.md) for the JVM and Android, which also has what Android's providers lack of
the above. Both wrap this backend: `PostQuantumCryptoBackend(DefaultCryptoBackend())`,
`BouncyCastleCryptoBackend(DefaultCryptoBackend())`.

Private keys are `SoftwarePrivateKey`s, raw key material in memory. The provider takes and hands out private
keys as byte arrays, and the backend wipes each such copy once the provider is done with it; the provider's
own key objects (JCA keys, say) cannot be wiped. Safari takes a P-256 or P-384 private key only together with its public
half. Those that were generated or imported have it. Give it to a `SoftwarePrivateKey` that you make yourself.

`importKeyPair` checks that the private key belongs to the public key, which costs a few key operations, so
import a static key once and keep the `KeyPair`. ML-KEM and ML-DSA keys, which this backend cannot use, get the
length check only.

## Public API and extending it

The public API is the class `DefaultCryptoBackend` with its no-argument constructor and the `CryptoBackend`
members, nothing else. It always uses the platform's default provider, and no cryptography-kotlin type
appears in it, so cryptography-kotlin is an `implementation` dependency: your code does not compile against
it, and its 0.x releases do not change kcoap's API. Choosing a provider (a FIPS JCA provider, say) may be
added later as a feature of its own. Until then, an application that needs another provider implements
`CryptoBackend` on it (on cryptography-kotlin, which it then declares itself), or wraps `DefaultCryptoBackend()`
in a decorator that overrides the operations the provider must perform.

The class is final ([ADR 0002](../docs/adr/0002-delegation-not-subclassing.md)). To change or add
operations, wrap it in a decorator that delegates everything else, and call the delegate where a subclass
called `super`:

```kotlin
class AuditedBackend(private val inner: CryptoBackend = DefaultCryptoBackend()) : CryptoBackend by inner {
    override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray {
        audit.record(algorithm)                       // the application's own
        return inner.sign(algorithm, privateKey, data)
    }
}
```

A decorator forwards the `supports` members to its delegate, which probes its own operations, not the
decorator's. One that adds or removes an algorithm overrides the matching `supports` members, as
`BouncyCastleCryptoBackend` does for ML-KEM and ML-DSA ([ADR 0001](../docs/adr/0001-crypto-capabilities.md)).
A key-store backend is such a decorator too ([kcoap-crypto](../kcoap-crypto/README.md#keys-in-a-key-store)).

## Capabilities and fallbacks

The code is the same on every target; providers differ in what they offer, and the backend adapts by
asking the provider, never by checking the platform:

| Need | Provider has it | Provider lacks it |
|---|---|---|
| AES blocks for CCM | AES-ECB, all blocks of a message in one call; its CBC-MAC with one call of AES-CBC | AES-CTR block by block: a zero block encrypted with the input as the counter is `AES_K(input)` (WebCrypto, whose AES-CBC does the CBC-MAC) |
| ECDH or ECDSA from a compressed point | — | the contract asks for uncompressed points, which protocol code makes with `Sec1` (kcoap-crypto); this backend also takes compressed ones and expands them with `Sec1` before the provider sees them |
| An AEAD, curve or key size | used | `UnsupportedAlgorithmException`: ChaCha20/Poly1305 on WebCrypto, 192-bit AES in Chromium, X25519 or Ed25519 in browsers that predate them |

The `supports` members of `CryptoBackend` ask in advance, the same way for every platform and every
backend ([ADR 0001](../docs/adr/0001-crypto-capabilities.md)). This backend probes each algorithm once
per instance, by running it on throwaway keys, and memoizes the answer, so later questions cost a lookup
however many callers ask at once; that also absorbs the differences between browsers.
`CipherSuite.isSupportedBy(crypto, method)` in `kcoap-edhoc` builds on them, and EDHOC offers and accepts
only the suites they allow.

A platform may name an algorithm it does not have and fail only when it is used, and its exceptions do not say
which failure it was. So when a platform call fails, the backend tries the same operation once on random keys and
input of its own. If that fails twice in a row, the algorithm is missing: `UnsupportedAlgorithmException`, with the
platform's exception as the cause. Otherwise the failure is about this input and leaves as an exception, also on
WebCrypto, whose rejections are not Kotlin exceptions, so protocol code turns it into a protocol error. A forged
ciphertext is an `AeadAuthenticationException`, and a wrong signature is `false`.

ChaCha20/Poly1305, X25519 and Ed25519 have no common-code fallback: they process secret keys, and
constant-time arithmetic is not something Kotlin/JS can promise. Point decompression only sees public
values.

## Verified by

| Test | What |
|---|---|
| `AesCcmTest` | all 24 RFC 3610 packets, the RFC 8613 Appendix C AEAD vectors, tampering |
| `AesBlockTest` | FIPS 197 Appendix C through both AES-block constructions, ECB and CTR agree where ECB exists, many blocks in one call against single ones and NIST SP 800-38A Appendix F, RFC 3610 through CTR |
| `HkdfTest` | RFC 5869, RFC 8613 Appendix C key derivation |
| `AsymmetricTest` | RFC 7748 (X25519), RFC 8032 (Ed25519), ECDH and ECDSA on fresh keys, compressed points, fresh platform keys of both parities through `Sec1` (whose vectors are in kcoap-crypto), unusable peer keys |
| `PlatformAeadTest`, `CapabilitiesTest` | every AEAD round-trips or is reported unsupported; the mandatory algorithms are supported everywhere |
| `DefaultCryptoBackendConformanceTest` | the conformance suite of [kcoap-crypto-testsuite](../kcoap-crypto-testsuite/README.md): every `supports` answer holds on the target it runs on, what is supported reproduces a published known answer, and the capability report of the target goes to the build log |
| `DefaultCryptoBackendHostileInputTest` | the hostile-input suite of the same module: Wycheproof cases, lengths on a boundary, keys off the curve or of low order, key pairs that cannot work |
| `MatchingKeyPairTest` | an imported private key belongs to its public key, for every key type the target has |
| `RawPrivateKeysTest` | the copies of a private key handed to the provider or taken from it are wiped, also when the provider fails, and keys stay usable after |
| `SupportsMemoTest` | a provider that counts lookups is reached only by the first question about an algorithm, also when callers race on real threads (the testkit's `Stress`); the KEM and SHAKE256 answers, which never reach the provider, come from the memo too |
| `MissingEngineTest` (JVM) | a JCA provider that hides or breaks one engine at a time: the capability contract holds, nothing missing is taken for a forgery, and a failure that passes is neither remembered nor taken for a wrong signature |
| `PublicHalfNeededTest` (JVM) | a JCA provider that takes an EC private key only with its public half, as Safari does: the capability contract holds, and stored keys work |
| `BouncyCastleDifferentialTest` (JVM) | CCM for every tag and nonce length, GCM and ChaCha20/Poly1305 against Bouncy Castle |
| `ConsumerRulesTest` (JVM) | the jar's R8 rules cover every Bouncy Castle class cryptography-kotlin's JDK provider refers to (below) |

All but the JVM ones run on every target: JVM, Linux native, Apple native (on macOS), and Node.js as
JavaScript and as Wasm.

## Android and R8

The jvm jar carries R8 and ProGuard rules (`META-INF/proguard/kcoap-crypto-default.pro`), which the
Android Gradle plugin applies to an app's release build without any rule of the app's own.
cryptography-kotlin's JDK provider refers to Bouncy Castle and uses it only when `Class.forName` finds it
at runtime; the rules tell R8 that the classes may be missing, which they are in an app that does not use
`kcoap-crypto-bc`. Without them R8 fails such an app's release build. The classical flavor of
[samples/android-consumer](../samples/android-consumer/README.md) shrinks with them in CI.

