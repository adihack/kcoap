# kcoap-crypto-keystore

Private keys that stay in a key store. EDHOC authenticates with a key that the store keeps and kcoap never sees: in the
Android KeyStore, a PKCS#11 token, Apple's Secure Enclave or Keychain, or as a WebCrypto key that no script can read.

```kotlin
val crypto = KeyStoreCryptoBackend(DefaultCryptoBackend())       // one backend, for stored keys and for keys in memory
val keys = JcaPrivateKey.load(store, "device")                   // Android and the JVM; the other platforms are below
val own = LocalCredential.signature(credential, identifier, keys.privateKey)
```

The module is a decorator and one class per platform:

- **`KeyStoreCryptoBackend(software)`** is the `CryptoBackend` for everything. What needs a stored key goes to its store,
  and the rest, ephemeral keys included, to `software`.
- **`StoredPrivateKey`** is the key as kcoap passes it around, a reference. `JcaPrivateKey`, `SecKeyPrivateKey` and
  `WebCryptoPrivateKey` extend it, and so can an application, for a store that is not here.

```kotlin
dependencies {
    val kcoap = "0.2.0"                                       // one version for every kcoap module
    implementation("dev.kcoap:kcoap-crypto-default:$kcoap")   // the software backend
    implementation("dev.kcoap:kcoap-crypto-keystore:$kcoap")
}
```

## Which key for what

EDHOC's method 0, where both sides sign, asks a store for signatures only, which every store has. Methods 1 to 3 need a key
that agrees on Diffie-Hellman secrets, which fewer stores have.

| Store | Class | Signs | Agrees on secrets | Tested with |
|---|---|---|---|---|
| Android KeyStore | `JcaPrivateKey` | ES256, ES384; Ed25519 from API level 33 on | P-256, P-384 from API level 31 on; X25519 from 33 on | emulators of API levels 26, 29, 33 and 36 |
| PKCS#11, through `SunPKCS11` | `JcaPrivateKey` | ES256, ES384 | P-256, P-384 | SoftHSM 2.6 |
| Any other JCA provider | `JcaPrivateKey` | what it has of ES256, ES384, Ed25519, ML-DSA | what it has of P-256, P-384, X25519, X448 | the JDK's providers and Bouncy Castle's |
| Secure Enclave, Keychain | `SecKeyPrivateKey` | ES256; ES384 outside the Secure Enclave | P-256; P-384 outside the Secure Enclave | `SecKey`s in memory, on macOS and the iOS simulator |
| WebCrypto, not extractable | `WebCryptoPrivateKey` | ES256, ES384, Ed25519 | P-256, P-384, X25519 | Node.js, Chrome, Firefox, Safari |

**Not tested on hardware.** An emulator's KeyStore and SoftHSM are software that follows the rules of the real thing, and
CI's Macs have no Secure Enclave. Keys from there are used through the same calls, but try yours before you rely on it.

The backend answers `supports` with what `software` says and never asks a store, where a probe could leave a key behind or
ask for a fingerprint. Two things follow:

- **`software` must know the algorithm too**, since it verifies what the peer signs. On Android the platform has no Ed25519
  for kcoap, so a stored Ed25519 key needs `KeyStoreCryptoBackend(BouncyCastleCryptoBackend(DefaultCryptoBackend()))`.
- **That a store cannot do something shows when it is asked to**, with a `StoredKeyException`.

## Android

The application makes the key, since what protects it is its decision, and loads it at every start:

```kotlin
val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
if (!store.containsAlias("device")) {
    val spec = KeyGenParameterSpec.Builder("device", KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)        // ES256 signs a SHA-256 digest; ES384 needs DIGEST_SHA384
        .build()
    KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        .apply { initialize(spec) }
        .generateKeyPair()
}
val keys = JcaPrivateKey.load(store, "device")
```

`keys.publicKey` is what the credential and the peer need. For static Diffie-Hellman the purpose is `PURPOSE_AGREE_KEY`,
without a digest; `ed25519` takes `DIGEST_NONE`.

A key that the user has to unlock (`setUserAuthenticationRequired`) makes a handshake fail with a `StoredKeyException` until
they do; its `cause` is Android's `UserNotAuthenticatedException`. Ask the user, then start the handshake again.

## PKCS#11

```kotlin
val provider = Security.getProvider("SunPKCS11").configure("/etc/gateway/token.cfg")
val store = KeyStore.getInstance("PKCS11", provider).apply { load(null, pin) }
val keys = JcaPrivateKey.load(store, "gateway")
```

The provider need not be installed: the key remembers it. The store lists a key only together with a certificate for it.
For static Diffie-Hellman the configuration has to let the secrets out, though not the key, or the token answers
`CKR_ATTRIBUTE_SENSITIVE`:

```
attributes(*, CKO_SECRET_KEY, CKK_GENERIC_SECRET) = {
  CKA_SENSITIVE = false
  CKA_EXTRACTABLE = true
}
```

## iPhone and Mac

```kotlin
// key: a SecKeyRef that SecKeyCreateRandomKey or SecItemCopyMatching returned
val keys = SecKeyPrivateKey.of(key)
```

The Secure Enclave has P-256 alone (`kSecAttrTokenIDSecureEnclave`), so ES256 and EDHOC's suites 2, 3, 5 and 6. When the
framework refuses, the `cause` of the `StoredKeyException` is a `SecKeyException` with its `NSError`, which tells a user who
said no from a key that is gone.

## Browsers

```kotlin
val keys = WebCryptoPrivateKey.generateForSigning(SignatureAlgorithm.ES256)   // not extractable
```

To keep it across visits, store `(keys.privateKey as WebCryptoPrivateKey).key`, a `CryptoKey`, in IndexedDB together with
`keys.publicKey`, and make the pair again with `KeyPair(publicKey, WebCryptoPrivateKey(key))`. A script that got into the page
can use the key while it runs there, and cannot take it along.

## A store of your own

```kotlin
class SecureElementKey(private val slot: Int, private val element: SecureElement) : StoredPrivateKey(KeyType.P256) {
    override suspend fun sign(algorithm: SignatureAlgorithm, data: ByteArray): ByteArray = try {
        element.sign(slot, data)                                  // raw r || s; EcdsaSignatureCodec.fromDer converts DER
    } catch (e: IOException) {
        throw StoredKeyException("The secure element does not answer", e)
    }
}
```

`sign` and `keyAgreement` may suspend for as long as they need. The backend has checked what it passes, a peer's key above
all, and checks what comes back.

## What it leaves to you

- **Making, finding and deleting keys.** `destroy()` on a stored key does nothing: the key stays in its store.
- **Certificates.** `load` reads the public key from the one that the store has, which on Android is a placeholder.
- **Everything symmetric.** OSCORE's keys and pre-shared keys are in memory. They come and go with a session, where the
  long-term key does not.

## Tests

```bash
./gradlew :kcoap-crypto-keystore:allTests
```

`StoredKeyContractTest` is the same for every store: signatures verify in software, secrets equal those of the other side, a
peer's key that is none is refused, and EDHOC handshakes pass with methods 0 and 3. `SoftHsmInteropTest` runs it on a token
and is one of the [cross-tests](../docs/testing.md#4-live-interop-with-libcoap-and-libedhoc); it needs the package `softhsm2`.
`AndroidKeyStoreTest` of `samples/android-consumer` runs it [on a device](../docs/testing.md#on-an-android-device).
