package dev.kcoap.edhoc

import dev.kcoap.common.toHex
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.CertificateRefusal
import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.CertificateValidator
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.x509.CertificateFormatException
import dev.kcoap.crypto.x509.ExpectedIdentity
import dev.kcoap.crypto.x509.TestIssuer
import dev.kcoap.crypto.x509.X509Certificate
import dev.kcoap.crypto.x509.X509PathValidator
import dev.kcoap.edhoc.vectors.Rfc9529Trace1
import dev.kcoap.edhoc.vectors.Rfc9529Trace2
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

/** Authentication credentials and the trusted-credentials resolver; X.509 parsing is tested in kcoap-crypto. */
class CredentialTest {
    private val backend = DefaultCryptoBackend()

    private fun ccs(type: KeyType, publicKey: ByteArray): AuthenticationCredential =
        AuthenticationCredential.ccs(CwtClaimsSet(null, Fixtures.coseKey(type, publicKey)))

    /**
     * X.509 credentials (RFC 9528 §3.5.2): CRED_x is the DER certificate as a CBOR byte string, and the key
     * comes from kcoap-crypto's parser, whose own tests cover the DER.
     */
    @Test
    fun x509CredentialsCarryTheCertificateAndItsKey() {
        val credential = AuthenticationCredential.x509(Rfc9529Trace1.CRED_I.hex())
        assertEquals(Rfc9529Trace1.CRED_I_CBOR, credential.encoded.toHex())
        assertEquals(KeyType.ED25519, credential.keyType)
        assertEquals(Rfc9529Trace1.PK_I, credential.publicKey.toHex())
        assertEquals(X509Certificate.parse(Rfc9529Trace1.CRED_I.hex()), credential.certificate)
        assertEquals("EDHOC Initiator Ed25519", credential.certificate!!.subjectCommonName)
        assertNull(credential.claimsSet)
    }

    /** A certificate kcoap cannot use fails with the parser's exception, not [IllegalArgumentException]. */
    @Test
    fun unusableCertificatesFailWithCertificateFormatException() = runTest {
        val truncated = Rfc9529Trace1.CRED_I.hex().let { it.copyOf(it.size - 1) }
        assertFailsWith<CertificateFormatException> { AuthenticationCredential.x509(truncated) }
        val ed448 = TestCertificates.certificate(TestCertificates.algorithm("2b6571"), ByteArray(57), "ed448")
        assertFailsWith<CertificateFormatException> { AuthenticationCredential.x509(ed448) }
        val pinned = AuthenticationCredential.x509(Rfc9529Trace1.CRED_R.hex())
        val root = X509Certificate.parse(TestIssuer.root(backend).certificate)
        val validator = X509PathValidator(backend, listOf(root), ExpectedIdentity.NotChecked)
        for (chain in listOf(truncated, ed448)) {
            val identifier = CredentialIdentifier.X509Chain(listOf(chain))
            val others = TrustedCredentials(backend, listOf(pinned)).resolve(identifier)
            assertEquals(emptyList(), others, "not the pinned one")
            val refused = assertFailsWith<EdhocException> {
                TrustedCredentials(backend, listOf(pinned), validator).resolve(identifier)
            }
            val message = refused.message!!
            assertTrue(message.startsWith("Certificate chain not trusted: Certificate 0 cannot be read"), message)
        }
    }

    @Test
    fun ccsCredentials() {
        val credR = AuthenticationCredential.ccs(Rfc9529Trace2.CRED_R.hex())
        assertEquals(KeyType.P256, credR.keyType)
        assertEquals("32", credR.kid!!.toHex())
        assertEquals(Rfc9529Trace2.CRED_R, credR.encoded.toHex())
        assertEquals("example.edu", credR.claimsSet!!.subject)
        assertNull(credR.certificate)
        assertEquals("AuthenticationCredential(CCS, P256, kid=32)", credR.toString())
        assertEquals(credR, AuthenticationCredential.ccs(CwtClaimsSet.decode(Rfc9529Trace2.CRED_R.hex())))
        assertEquals(credR.hashCode(), AuthenticationCredential.ccs(Rfc9529Trace2.CRED_R.hex()).hashCode())
        assertNotEquals<Any>(credR, "credential")
        val x509 = AuthenticationCredential.x509(Rfc9529Trace1.CRED_R.hex(), kid = "07".hex())
        assertEquals("AuthenticationCredential(X.509, ED25519, kid=07)", x509.toString())
        assertNotEquals(x509, AuthenticationCredential.x509(Rfc9529Trace1.CRED_R.hex()))
        val withoutKid = AuthenticationCredential.x509(Rfc9529Trace1.CRED_R.hex())
        assertEquals("AuthenticationCredential(X.509, ED25519)", withoutKid.toString())
    }

    @Test
    fun localCredentialsCheckTheirKeys() = runTest {
        val ed = backend.generateKeyPair(KeyType.ED25519)
        val x = backend.generateKeyPair(KeyType.X25519)
        val edCredential = ccs(KeyType.ED25519, ed.publicKey)
        val xCredential = ccs(KeyType.X25519, x.publicKey)
        val id = CredentialIdentifier.KeyId("01".hex())
        assertFailsWith<IllegalArgumentException> { LocalCredential.signature(edCredential, id, x.privateKey) }
        assertFailsWith<IllegalArgumentException> { LocalCredential.signature(xCredential, id, x.privateKey) }
        assertFailsWith<IllegalArgumentException> {
            LocalCredential.staticDiffieHellman(edCredential, id, ed.privateKey)
        }
        val signer = LocalCredential.signature(edCredential, id, ed.privateKey)
        assertTrue(signer.isUsableFor(AuthenticationKind.SIGNATURE, CipherSuite.SUITE_0))
        assertTrue(!signer.isUsableFor(AuthenticationKind.STATIC_DH, CipherSuite.SUITE_0))
        assertTrue(!signer.isUsableFor(AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2))
        val dh = LocalCredential.staticDiffieHellman(xCredential, id, x.privateKey)
        assertTrue(dh.isUsableFor(AuthenticationKind.STATIC_DH, CipherSuite.SUITE_6))
        assertTrue(!dh.isUsableFor(AuthenticationKind.STATIC_DH, CipherSuite.SUITE_PQC_1))
        assertTrue(dh.toString().startsWith("LocalCredential(STATIC_DH, AuthenticationCredential(CCS, X25519)"))
        assertEquals("PrivateKey(X25519)", (dh.privateKey as SoftwarePrivateKey).toString())
    }

    /**
     * RFC 9052 §7.1: `key_ops` restricts what a key is used for. A signature key must name "verify" (RFC 9053 §2.2);
     * a static DH key names nothing (§6.3.1) or the operations of its private key.
     */
    @Test
    fun keyOperationsRestrictWhatACredentialAuthenticatesWith() {
        fun usable(type: CoseCurve, kind: AuthenticationKind, operations: Set<Int>?): Boolean {
            val key = CoseKey(CoseKeyType.OKP, type, ByteArray(32) { 7 }, keyOperations = operations)
            val credential = AuthenticationCredential.ccs(CwtClaimsSet("x", key).encoded)
            return Handshake.isUsable(credential, kind, CipherSuite.SUITE_0)
        }
        for (operations in listOf(null, emptySet(), setOf(1), setOf(2), setOf(1, 2), setOf(7), setOf(8))) {
            assertEquals(
                operations == null || 2 in operations,
                usable(CoseCurve.ED25519, AuthenticationKind.SIGNATURE, operations), "signature $operations",
            )
            assertEquals(
                operations == null || operations.isEmpty() || 7 in operations || 8 in operations,
                usable(CoseCurve.X25519, AuthenticationKind.STATIC_DH, operations), "static DH $operations",
            )
        }
    }

    /**
     * RFC 9052 §7.1: "If this parameter is present in the key structure, the application MUST verify that this algorithm
     * matches the algorithm for which the key is being used. If the algorithms do not match, then this key object MUST
     * NOT be used to perform the cryptographic operation."
     */
    @Test
    fun rfc9052Section7_1TheAlgorithmOfAKeyMustBeTheOneItIsUsedWith() {
        fun usable(curve: CoseCurve, kind: AuthenticationKind, suite: CipherSuite, algorithm: Int?): Boolean {
            val x = curve.pointSize().let { ByteArray(it) { 7 } }
            val isEc2 = curve == CoseCurve.P_256 || curve == CoseCurve.P_384
            val type = if (isEc2) CoseKeyType.EC2 else CoseKeyType.OKP
            val key = CoseKey(type, curve, x, y = x.takeIf { isEc2 }, algorithm = algorithm)
            val credential = AuthenticationCredential.ccs(CwtClaimsSet("x", key).encoded)
            return Handshake.isUsable(credential, kind, suite)
        }
        val signing = listOf(
            Triple(CoseCurve.ED25519, CipherSuite.SUITE_0, setOf(-8, -19)),
            Triple(CoseCurve.P_256, CipherSuite.SUITE_2, setOf(-7, -9)),
            Triple(CoseCurve.P_384, CipherSuite.SUITE_24, setOf(-35, -51)),
        )
        // ES256, EdDSA, ESP256, Ed25519, ES384, ES512, ESP384, ESP512, Ed448, ECDH-SS + HKDF-256, A128GCM, unassigned.
        val algorithms = listOf(-7, -8, -9, -19, -35, -36, -51, -52, -53, -27, 1, 0)
        for ((curve, suite, matching) in signing) {
            assertTrue(usable(curve, AuthenticationKind.SIGNATURE, suite, null))
            for (algorithm in algorithms) {
                val isUsable = usable(curve, AuthenticationKind.SIGNATURE, suite, algorithm)
                assertEquals(algorithm in matching, isUsable, "$curve with $algorithm")
            }
        }
        // EDHOC's static DH is none of COSE's algorithms, and a P-256 key for signatures is not for it either.
        val agreeing = listOf(CoseCurve.X25519 to CipherSuite.SUITE_0, CoseCurve.P_256 to CipherSuite.SUITE_2)
        for ((curve, suite) in agreeing) {
            assertTrue(usable(curve, AuthenticationKind.STATIC_DH, suite, null))
            for (algorithm in algorithms) {
                assertFalse(usable(curve, AuthenticationKind.STATIC_DH, suite, algorithm), "$curve with $algorithm")
            }
        }
    }

    /** Signatures verify under it that anybody can write, so it proves nothing about a peer, whatever it comes in. */
    @Test
    fun anEd25519KeyOfLowOrderAuthenticatesNobody() = runTest {
        val identity = ByteArray(32).also { it[0] = 1 }
        val anyKey = backend.generateKeyPair(KeyType.ED25519).privateKey
        val certificate = TestIssuer.root(backend).issue("x", KeyPair(identity, anyKey))
        for (credential in listOf(ccs(KeyType.ED25519, identity), AuthenticationCredential.x509(certificate))) {
            val kind = AuthenticationKind.SIGNATURE
            assertFalse(Handshake.isUsable(credential, kind, CipherSuite.SUITE_0), "$credential")
        }
    }

    private fun CoseCurve.pointSize(): Int = if (this == CoseCurve.P_384) 48 else 32

    /**
     * An own credential whose `key_ops` rule out its use authenticates to no peer that checks them, so it is refused
     * where it is configured, with the reason: a Responder would otherwise turn away every message_1.
     */
    @Test
    fun localCredentialsMustBeAllowedTheirUse() = runTest {
        val id = CredentialIdentifier.KeyId("01".hex())
        for ((curve, kind, operations) in listOf(
            Triple(CoseCurve.ED25519, AuthenticationKind.SIGNATURE, setOf(1)),
            Triple(CoseCurve.X25519, AuthenticationKind.STATIC_DH, setOf(2)),
        )) {
            val pair = backend.generateKeyPair(curve.keyType)
            fun local(keyOperations: Set<Int>?): LocalCredential {
                val key = CoseKey(CoseKeyType.OKP, curve, pair.publicKey, keyOperations = keyOperations)
                return LocalCredential(AuthenticationCredential.ccs(CwtClaimsSet("x", key)), id, pair.privateKey, kind)
            }
            assertTrue(local(null).isUsableFor(kind, CipherSuite.SUITE_0))
            val failure = assertFailsWith<IllegalArgumentException>("$kind") { local(operations) }
            assertEquals("The key_ops or alg of the credential do not allow $kind (RFC 9052 §7.1)", failure.message)
        }
    }

    /**
     * RFC 8392 §3.1.4: kcoap has no wall clock and accepts an expired CCS; the resolver that the KDoc of
     * [CwtClaimsSet] shows refuses it.
     */
    @Test
    fun aResolverCanRefuseExpiredCredentials() = runTest {
        // { 4: 1000, 8: { 1: COSE_Key } }
        val expiring = "a2041903e808a101a401010241012006".hex() + "215820".hex() + ByteArray(32) { 7 }
        val credential = AuthenticationCredential.ccs(expiring)
        val trusted = TrustedCredentials(backend, listOf(credential))
        val id = CredentialIdentifier.KeyId("01".hex())
        assertEquals(listOf(credential), trusted.resolve(id), "not enforced by kcoap")
        for ((now, expected) in listOf(999L to listOf(credential), 1000L to emptyList(), 1001L to emptyList())) {
            val resolver = CredentialResolver { identifier ->
                trusted.resolve(identifier).filter { candidate ->
                    candidate.claimsSet?.expirationTime?.let { Instant.fromEpochSeconds(now) < it } ?: true
                }
            }
            assertEquals(expected, resolver.resolve(id), "at $now")
        }
    }

    @Test
    fun trustedCredentialsResolveEveryIdentifierType() = runTest {
        val certificateR = AuthenticationCredential.x509(Rfc9529Trace1.CRED_R.hex())
        val certificateI = AuthenticationCredential.x509(Rfc9529Trace1.CRED_I.hex())
        val ccs = AuthenticationCredential.ccs(Rfc9529Trace2.CRED_R.hex())
        val resolver = TrustedCredentials(backend, listOf(certificateR, ccs))

        assertEquals(listOf(ccs), resolver.resolve(CredentialIdentifier.KeyId("32".hex())))
        assertEquals(emptyList(), resolver.resolve(CredentialIdentifier.KeyId("33".hex())))
        val thumbprintR = CredentialIdentifier.x509Thumbprint(backend, certificateR.certificate!!.encoded)
        val thumbprintI = CredentialIdentifier.x509Thumbprint(backend, certificateI.certificate!!.encoded)
        assertEquals(listOf(certificateR), resolver.resolve(thumbprintR))
        assertEquals(emptyList(), resolver.resolve(thumbprintI))
        assertEquals(listOf(ccs), resolver.resolve(CredentialIdentifier.Kccs(ccs.claimsSet!!)))
        val otherCcs = AuthenticationCredential.ccs(Rfc9529Trace2.CRED_I.hex())
        assertEquals(emptyList(), resolver.resolve(CredentialIdentifier.Kccs(otherCcs.claimsSet!!)))
        val chainR = CredentialIdentifier.X509Chain(listOf(Rfc9529Trace1.CRED_R.hex()))
        assertEquals(listOf(certificateR), resolver.resolve(chainR))
        assertEquals(emptyList(), resolver.resolve(CredentialIdentifier.X509Chain(listOf(Rfc9529Trace1.CRED_I.hex()))))
        assertEquals(emptyList(), resolver.resolve(CredentialIdentifier.Other(dev.kcoap.cbor.CborMap())))

        val root = "3000".hex()
        val validating = TrustedCredentials(
            backend, emptyList(),
            CertificateValidator { chain ->
                if (chain.last().contentEquals(root)) {
                    CertificateValidation.Trusted(X509Certificate.parse(chain.first()))
                } else {
                    CertificateValidation.Refused(CertificateRefusal.UNTRUSTED, "untrusted root")
                }
            },
        )
        val accepted = validating.resolve(CredentialIdentifier.X509Chain(listOf(Rfc9529Trace1.CRED_I.hex(), root)))
        assertContentEquals(certificateI.encoded, accepted.single().encoded)
        val rejected = assertFailsWith<EdhocException> {
            validating.resolve(CredentialIdentifier.X509Chain(listOf(Rfc9529Trace1.CRED_I.hex(), "3001".hex())))
        }
        assertEquals("Certificate chain not trusted: untrusted root", rejected.message, "for the log of this side")
        assertEquals("Authentication failed", rejected.error.diagnostic, "the peer is not told why")
    }
}
