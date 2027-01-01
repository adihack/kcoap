# kcoap-crypto

The seam between kcoap's protocols and cryptography, and the building blocks they share. Protocol code
(OSCORE, EDHOC, COSE, DTLS) never calls a platform API: it calls a `CryptoBackend`, and what every
backend would otherwise implement again is common code here. Pure Kotlin with no platform dependencies,
so it builds for every target, browsers included; the backends live in `kcoap-crypto-default` (the
platform's cryptography), `kcoap-crypto-pq` (post-quantum in common Kotlin) and `kcoap-crypto-bc` (post-quantum on
Bouncy Castle).

| Type | What it is |
|---|---|
| `CryptoBackend` | The SPI, all `suspend` (WebCrypto is asynchronous): digest, HMAC, the AES block, AEADs, key pairs, key agreement, signatures, KEMs, and the `supports` members that say what runs ([ADR 0001](../docs/adr/0001-crypto-capabilities.md)) |
| `PrivateKey`, `SoftwarePrivateKey`, `KeyPair`, `KemEncapsulation` | Opaque private-key handles with `destroy()`, a software key in memory, raw public keys, a KEM result whose secret leaves only through `sharedSecret()` |
| `AesCcm`, `Hkdf`, `Shake256`, `Kmac256` | AES-CCM on the backend's AES block (RFC 3610), HKDF on its HMAC (RFC 5869), SHAKE256 and KMAC256 on Keccak (FIPS 202, NIST SP 800-185). SHA-3 and SHAKE128, which ML-KEM and ML-DSA need, are for kcoap's modules only (`@InternalKcoapApi`) |
| `Sec1` | P-256 and P-384 points checked to be on the curve, and compressed ones expanded to `04 \|\| x \|\| y` (SEC 1 v2 §3.2.2.1, §2.3.4) |
| `EcdsaSignatureCodec` | ECDSA signatures between raw `r \|\| s` (COSE) and DER (X.509, TLS) |
| `x509.X509PathValidator`, `x509.ExpectedIdentity`, `x509.KeyPurpose` | Validates a peer's certificate chain against trust anchors and the identity you expect (below) |
| `x509.X509Certificate`, `x509.SubjectPublicKeyInfo`, `x509.CertificateFormatException` | A certificate and a SubjectPublicKeyInfo, read in strict DER; one exception for whatever cannot be used, a `KcoapException` (kcoap-common) |
| `CertificateValidator`, `CertificateValidation` | The SPI for chain validation, shared by EDHOC and DTLS, and its answer: `Trusted` with the certificate, or `Refused` with a reason for this side's logs |

## The contract at the seam

Public keys cross the boundary in the raw encoding of their `KeyType`, and the same input behaves the
same way with every backend on every platform:

- **P-256 and P-384 keys are uncompressed SEC1 points** `04 || x || y`. Protocol code expands compressed
  ones with `Sec1` before any backend sees them: EDHOC's x-only ephemeral keys (RFC 9528 Appendix B),
  compressed keys in certificates (RFC 5480 §2.2), COSE_Key sign bits (RFC 9053 §7.1.1). Apple's SecKey
  and browsers' WebCrypto do not reliably take compressed points, and a secure element may not at all, so
  a backend need not.
- **ECDSA signatures are raw `r || s`**, as COSE uses them. DTLS and X.509 convert with
  `EcdsaSignatureCodec`, and a backend on a platform that signs in DER converts the other way.
- **SHAKE256 is a digest every backend answers.** One without a native SHAKE256 returns
  `Shake256.digest(data, 64)`. KMAC256 is common code on Keccak and never reaches the backend, as HKDF is
  common code on the backend's HMAC.
- **A missing algorithm is `UnsupportedAlgorithmException`** and nothing else, and `supports(x)` is false
  exactly where an operation on `x` would throw it. A backend's tests check this by extending the conformance
  suite of [kcoap-crypto-testsuite](../kcoap-crypto-testsuite/README.md), on every target the backend runs on.
  The platform's own exception goes along as the `cause`, here and in `AeadAuthenticationException`: a missing
  engine must not look like a forged message.
- **A backend refuses a peer key that gives a secret away**: a P-256 or P-384 point off the curve, for
  verification too, and an X25519 or X448 key of low order, whose shared secret is all zeros (RFC 7748 §6).
- **Every array has one owner.** Arguments stay the caller's and results become the caller's, which may wipe
  either once the operation returned. Only the key given to `aead` and `aesBlockCipher` goes over to the backend,
  whose cipher may keep the array itself. `Hkdf` wipes its own blocks and the PRK in between.
- **`importKeyPair` refuses a pair that cannot work.** The default checks the lengths, the range of a P-256 or
  P-384 private key and that the public point is on the curve. A software backend also checks that the two halves
  belong together, which takes the key itself; a decorator that delegates the import inherits the check.
- **ML-KEM and ML-DSA private keys are the seed or the expanded key**, told apart by length:
  `KeyType.seedLength` and `KeyType.expandedPrivateKeyLength` (FIPS 203 Algorithms 16 and 19, FIPS 204
  Algorithms 1 and 24), with ML-DSA's `tr` of `SignatureAlgorithm.trLength` bytes inside the expanded key. A
  software backend generates the seed and imports either, so keys move between backends and key formats
  unchanged.

## Keys in a key store

Android KeyStore, the Secure Enclave, a PKCS#11 token or a non-extractable WebCrypto key hold private keys
that never leave them. Such a store plugs in as a decorator of a software backend that overrides only the
private-key operations, and the same decorator then serves EDHOC (`LocalCredential`) and DTLS
(`DtlsLocalCredential`):

```kotlin
class KeyStoreKey(type: KeyType, val alias: String, private val store: PlatformKeyStore) : PrivateKey(type) {
    // Release the handle and delete the entry if the key was ephemeral. destroy() must not throw:
    // Android's KeyStore.deleteEntry can, so the failure is caught and reported here.
    override fun destroy() {
        try {
            store.delete(alias)
        } catch (e: Exception) {
            log.warn(e) { "Key-store entry $alias was not deleted" }   // a kcoap or application logger
        }
    }
}

class KeyStoreBackend(
    private val software: CryptoBackend,
    private val store: PlatformKeyStore,              // the application's wrapper around the platform API
) : CryptoBackend by software {
    override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray =
        if (privateKey !is KeyStoreKey) software.sign(algorithm, privateKey, data)
        // The store signs in DER, as JCA and SecKey do; COSE and the SPI want raw r || s.
        else EcdsaSignatureCodec.fromDer(algorithm, store.sign(privateKey.alias, data)) ?: error("Malformed signature")
    // The same for keyAgreement and decapsulate. Override supports(...) with static answers: a probe
    // could create a persistent key or prompt for a biometric.
}
```

Protocol code calls `PrivateKey.destroy()` on the keys it owns, such as EDHOC's ephemeral keys (RFC 9528
§9.8), whatever kind of handle they are; a software key overwrites its bytes and fails closed afterwards.
`destroy()` releases on a best-effort basis and must not throw, since it also runs while a failed handshake
cleans up. EDHOC logs one that throws anyway at WARN and carries on, so its other secrets are still wiped.

## Certificates

`X509PathValidator` decides whether to trust the certificate chain a peer sent. It is common code, the same on every
platform, and never asks the operating system's trust store:

```kotlin
val validator = X509PathValidator(
    crypto = crypto,
    trustAnchors = listOf(X509Certificate.parse(fleetRootDer)),
    identity = ExpectedIdentity.dnsName("gateway.example.com"),
)
when (val answer = validator.validate(chain)) {
    is CertificateValidation.Trusted -> answer.certificate     // the peer's
    is CertificateValidation.Refused -> log.warn { "${answer.reason}: ${answer.detail}" }   // not for the peer
}
```

> **There is no revocation check.** No OCSP and no CRL: a certificate whose key was stolen is trusted until it expires
> (RFC 7925 §4.4.3 leaves revocation to software updates). Issue short-lived certificates, or refuse the serial numbers
> you know with `X509Certificate.hasSerialNumber` in an `ExpectedIdentity { certificate -> ... }`; not hashes of
> certificates, since an ECDSA signature can be turned into a second valid one by anybody. **There is no RSA** either,
> neither keys nor signatures.

- **It follows RFC 5280 §6 in the profile of RFC 7925 §4.4**: ECDSA on P-256 with SHA-256 and on P-384 with SHA-384,
  Ed25519, and ML-DSA where the backend has it; validity on a `Clock` you can inject; basicConstraints with
  pathLenConstraint; keyUsage; extendedKeyUsage; names from the device up to the anchor.
- **What it does not understand, it refuses**: unknown critical extensions, and name constraints, policy constraints
  and inhibitAnyPolicy even when they are not critical. It also refuses an Ed25519 key of low order, for which anybody
  can sign, and ECDSA with the hash of another curve:
  OpenSSL signs with SHA-256 by default, so pass it `-sha384` for an authority with a P-384 key. A chain must be
  complete, in order and without extra certificates; the trust anchor may come along at its end.
- **The identity cannot be forgotten.** A valid chain only says that an authority knows the peer, not that it is the
  one you meant to talk to. `dnsName`, `uri`, `ipAddress` and `commonName` compare names, `anyOf` allows several, and
  a lambda decides on the certificate. An identity in another attribute of the subject is read by its OID, with
  `certificate.subjectAttribute("1.3.6.1.4.1.…")`. `ExpectedIdentity.NotChecked` accepts every peer of the authority,
  and says so where a reviewer sees it. A DNS name is compared with the subjectAltName only, never with the common
  name, and a wildcard matches nothing (RFC 7925 §4.4.1).
- **Purposes are named or refused.** Certificates with an extendedKeyUsage need one of the `purposes` you pass, such as
  `KeyPurpose.CLIENT_AUTH`, and all of a chain the same one; without any, only certificates that name none (or any) are
  accepted.
- **A device needs the time.** One that starts in 1970 trusts no chain until its clock is set.
- **The work is bounded**, since the chain arrives before the peer is authenticated: at most `maxChainLength` (4)
  certificates of 16 kB, and no signature is verified until everything else about the chain is right.

`X509Certificate.parse` reads the DER of a certificate (RFC 5280 §4.1), and `SubjectPublicKeyInfo.decode` that of a raw
public key (RFC 7250 §3). They recognize Ed25519, X25519, X448, P-256, P-384 and ML-DSA-44/65/87 keys, and hand out
P-256 and P-384 keys uncompressed. Whatever the bytes, they return or throw `CertificateFormatException`, so DER from a
peer never surfaces as an `IllegalArgumentException`.

Every field is read in the one encoding DER has for it, and an extension kcoap knows must be well-formed even when it
is not critical: two programs that read the same bytes differently are how a check is passed with a certificate it was
meant to stop. Parsing is not validation, though: a parsed certificate is anybody's until a validator trusted it or
the application pinned it.

## Verified by

| Test | What |
|---|---|
| `Sec1Test` | the SEC 2 base points, their doubles and triples, and the P-256 points of RFC 9529 §3, with y of both parities; x ≥ p, x off the curve, wrong lengths and prefixes |
| `PrimeFieldTest` | the field arithmetic under `Sec1` on a small prime, and the moduli it refuses |
| `EcdsaSignatureCodecTest` | minimal positive INTEGERs (X.690 §8.3.2), ES256 and ES384, strict DER only, and 4 000 mutated signatures that decode or give null |
| `X509CertificateTest`, `SubjectPublicKeyInfoTest` | the Ed25519 certificates of RFC 9529 §2, every recognized key algorithm, compressed keys, malformed and unsupported input, and 4 000 mutated certificates and keys each that parse or throw `CertificateFormatException` |
| `CertificateFieldsTest`, `ExpectedIdentityTest` | every field and extension in the one encoding DER has for it, and dozens of others that are refused; which names match |
| `X509PathValidatorTest` | chains signed in the test: each rule of RFC 5280 §6 and each refusal, path lengths, edges of the validity, anchors of the same name, how many signatures an untrusted chain costs; the certificates of RFC 9529 §2 under their root |
| `OpensslFixturesTest` | 30 chains made by OpenSSL 3.5, with the verdict of `openssl verify -x509_strict` on each (`tools/make-x509-fixtures.sh`), and 4 000 damaged ones that are all refused |
| `PkixDifferentialTest` (JVM) | the JDK's PKIX validation over chains with odd contents and correct signatures: none is trusted that the JDK refuses, and the fields are read alike; ML-DSA chains with Bouncy Castle |
| `KeccakTest`, `BackendDefaultsTest`, `ProbeTest` | FIPS 202 and SP 800-185 known answers; a backend with only the symmetric primitives; the default `supports` probes; key handles and KEM results |
| `PostQuantumKeyEncodingsTest` | the seed, expanded-key and `tr` lengths against FIPS 203 Tables 2 and 3 and FIPS 204 Tables 1 and 2, and none for the classical types |
| `Sec1DifferentialTest` (JVM) | 128 random points and 400 random x-coordinates against Bouncy Castle |
| `EcdsaSignatureCodecJcaTest` (JVM) | the JDK's DER and IEEE P1363 ECDSA signatures, each converted and verified as the other, on P-256 and P-384 |
| `KeccakDifferentialTest` (JVM) | SHA3-256, SHA3-512, SHAKE128, SHAKE256 and KMAC256 against Bouncy Castle |

All but the JVM ones run on every target: JVM, Linux native, Apple native (on macOS), and Node.js as
JavaScript and as Wasm. The AES-CCM and HKDF vectors run through the backends, in `kcoap-crypto-default`.
