package dev.kcoap.edhoc

import dev.kcoap.cose.Cwt
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.cose.CwtIssuer
import dev.kcoap.cose.ExpectedSubject
import dev.kcoap.cose.TrustedIssuers
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours

/**
 * The post-quantum suites with real ML-KEM (FIPS 203) and ML-DSA (FIPS 204) on both sides: libedhoc's suite -24 and a
 * private ML-KEM-1024 / ML-DSA-87 / SHA-384 suite in the shape of draft-ietf-lake-pqsuites TBD3, with credentials as
 * CCS (AKP COSE_Key), as CWT and as ML-DSA X.509 chains.
 */
abstract class PostQuantumHandshakes(
    private val initiatorBackend: CryptoBackend,
    private val responderBackend: CryptoBackend,
) {
    private val mlKem1024Suite = CipherSuite(
        -23, AeadAlgorithm.A256GCM, HashAlgorithm.SHA_384, 16, KeyExchangeAlgorithm.Kem(KemAlgorithm.ML_KEM_1024),
        SignatureAlgorithm.ML_DSA_87, AeadAlgorithm.A256GCM, HashAlgorithm.SHA_384,
    )

    @Test
    fun suitePqc1WithCcsCredentials() = runTest {
        val handshake = handshake(CipherSuite.SUITE_PQC_1, x509 = false)
        assertSessionsAgree(handshake, keyLength = 64)
        // message_1: 00 37 59 0320 <800-byte ek> C_I; message_2 starts with the 768-byte ciphertext.
        assertEquals(1 + 1 + 3 + 800 + 1, handshake.messages[0].size)
        assertTrue(handshake.messages[1].size > 3 + 768 + 2420, "G_Y and the ML-DSA-44 signature")
        assertEquals(KeyType.ML_DSA_44, handshake.responderSession.peerCredential.keyType)
    }

    @Test
    fun suitePqc1WithMlDsaCertificateChains() = runTest {
        val handshake = handshake(CipherSuite.SUITE_PQC_1, x509 = true)
        assertSessionsAgree(handshake, keyLength = 64)
        assertTrue(handshake.initiatorSession.peerCredentialIdentifier is CredentialIdentifier.X509Chain)
        assertEquals("pq responder", handshake.initiatorSession.peerCredential.certificate?.subjectCommonName)
    }

    @Test
    fun mlKem1024SuiteWithBothCredentialTypes() = runTest {
        for (x509 in listOf(false, true)) {
            val handshake = handshake(mlKem1024Suite, x509)
            assertSessionsAgree(handshake, keyLength = 48)
            assertTrue(handshake.messages[1].size > 1568 + 4627, "ML-KEM-1024 ciphertext and ML-DSA-87 signature")
        }
    }

    /** Peers with tokens (CWT) whose issuer signs with each parameter set of ML-DSA, and has a COSE_Key for it. */
    @Test
    fun suitePqc1WithTokensOfAnMlDsaIssuer() = runTest {
        val suite = CipherSuite.SUITE_PQC_1
        for (type in listOf(KeyType.ML_DSA_44, KeyType.ML_DSA_65, KeyType.ML_DSA_87)) {
            val issuer = initiatorBackend.generateKeyPair(type)
            val initiator = tokenCredential(initiatorBackend, issuer, "pq initiator")
            val responder = tokenCredential(responderBackend, issuer, "pq responder")
            val initiatorConfig = EdhocInitiatorConfig(
                EdhocMethod.SIGNATURE_SIGNATURE, listOf(suite), listOf(initiator), trusting(initiatorBackend, type, issuer),
            )
            val responderConfig = EdhocResponderConfig(
                setOf(EdhocMethod.SIGNATURE_SIGNATURE), listOf(suite), listOf(responder), trusting(responderBackend, type, issuer),
            )
            val handshake = Fixtures.handshake(
                initiatorBackend, initiatorConfig to responderConfig, withMessage4 = true, responderBackend,
            )
            assertSessionsAgree(handshake, keyLength = 64)
            assertEquals("pq initiator", handshake.responderSession.peerCredential.verifiedClaims?.subject, "$type")
            assertEquals("pq responder", handshake.initiatorSession.peerCredential.verifiedClaims?.subject, "$type")

            val stranger = trusting(responderBackend, type, initiatorBackend.generateKeyPair(type))
            val refused = assertFailsWith<EdhocException>("$type") { stranger.resolve(initiator.identifier) }
            assertTrue("The signature does not verify" in refused.message!!, "$type: ${refused.message}")
        }
    }

    /**
     * A flipped bit anywhere fails the session: in G_Y, ML-KEM's implicit rejection yields a different G_XY,
     * so PLAINTEXT_2 decrypts to garbage; in CIPHERTEXT_2 the ML-DSA signature fails; in message_3 the AEAD tag.
     */
    @Test
    fun tamperingFails() = runTest {
        for (position in listOf(10, -1)) {
            val (initiatorConfig, responderConfig) = configs(CipherSuite.SUITE_PQC_1, x509 = false)
            val initiator = EdhocInitiator(initiatorConfig, initiatorBackend)
            val responder = EdhocResponder(responderConfig, responderBackend)
            responder.processMessage1(initiator.createMessage1())
            val message2 = responder.createMessage2()
            val index = if (position < 0) message2.size + position else position
            message2[index] = (message2[index].toInt() xor 1).toByte()
            assertFailsWith<EdhocException> { initiator.processMessage2(message2) }
            assertEquals(EdhocPhase.ABORTED, initiator.phase)
        }
        val (initiatorConfig, responderConfig) = configs(CipherSuite.SUITE_PQC_1, x509 = true)
        val initiator = EdhocInitiator(initiatorConfig, initiatorBackend)
        val responder = EdhocResponder(responderConfig, responderBackend)
        responder.processMessage1(initiator.createMessage1())
        initiator.processMessage2(responder.createMessage2())
        val message3 = initiator.createMessage3().bytes
        message3[message3.size - 1] = (message3[message3.size - 1].toInt() xor 1).toByte()
        val failure = assertFailsWith<EdhocException> { responder.processMessage3(message3) }
        assertEquals("Decryption of message_3 failed", failure.error.diagnostic)
    }

    /** FIPS 203 §7.2: a G_X of the right length whose coefficients are not below q is no encapsulation key. */
    @Test
    fun aShareThatFailsTheModulusCheckFailsTheHandshake() = runTest {
        val responder = EdhocResponder(configs(CipherSuite.SUITE_PQC_1, x509 = false).second, responderBackend)
        val gX = ByteArray(800) { 0xff.toByte() }
        val suites = listOf(CipherSuite.SUITE_PQC_1.value)
        val message1 = Message1(0, suites, gX, ConnectionIdentifier.ofInt(1), emptyList())
        val failure = assertFailsWith<EdhocException> {
            responder.processMessage1(message1.encode())
            responder.createMessage2()
        }
        assertEquals("Invalid ML_KEM_512 encapsulation key", failure.error.diagnostic)
        assertEquals(EdhocPhase.ABORTED, responder.phase)
    }

    private suspend fun handshake(suite: CipherSuite, x509: Boolean): Fixtures.Handshake =
        Fixtures.handshake(initiatorBackend, configs(suite, x509), withMessage4 = true, responderBackend)

    private suspend fun configs(suite: CipherSuite, x509: Boolean): Pair<EdhocInitiatorConfig, EdhocResponderConfig> {
        val initiator = credential(initiatorBackend, suite.signature.keyType, "pq initiator", 0x2b, x509)
        val responder = credential(responderBackend, suite.signature.keyType, "pq responder", 0x32, x509)
        return Fixtures.configs(EdhocMethod.SIGNATURE_SIGNATURE, suite, initiator, responder)
    }

    /** A token of the [issuer], who has a key of the Initiator's backend, about [name], who has one for suite -24. */
    private suspend fun tokenCredential(backend: CryptoBackend, issuer: KeyPair, name: String): LocalCredential {
        val pair = backend.generateKeyPair(KeyType.ML_DSA_44)
        val now = Clock.System.now()
        val claims = CwtClaimsSet(
            name, Fixtures.coseKey(KeyType.ML_DSA_44, pair.publicKey), "pq issuer", listOf("pq peers"),
            expirationTime = now + 1.hours, issuedAt = now,
        )
        val token = Cwt.sign(claims, issuer.privateKey, initiatorBackend).encode()
        val credential = AuthenticationCredential.cwt(token)
        return LocalCredential.signature(credential, CredentialIdentifier.Kcwt(token), pair.privateKey)
    }

    private fun trusting(backend: CryptoBackend, type: KeyType, issuer: KeyPair): CredentialResolver {
        val trusted = CwtIssuer("pq issuer", Fixtures.coseKey(type, issuer.publicKey))
        val subject = ExpectedSubject { it.subject.orEmpty().startsWith("pq ") }
        val validator = TrustedIssuers(backend, listOf(trusted), audience = "pq peers", subject = subject)
        return TrustedCredentials(backend, emptyList(), cwtValidator = validator)
    }

    private suspend fun assertSessionsAgree(handshake: Fixtures.Handshake, keyLength: Int) {
        val initiator = handshake.initiatorSession
        val responder = handshake.responderSession
        assertEquals(keyLength, initiator.prkOut().size)
        assertContentEquals(initiator.prkOut(), responder.prkOut())
        assertContentEquals(initiator.oscoreMasterSecret(), responder.oscoreMasterSecret())
        assertContentEquals(initiator.oscoreMasterSalt(), responder.oscoreMasterSalt())
        val context = "post-quantum".encodeToByteArray()
        assertContentEquals(initiator.exporter(40000, context, 32), responder.exporter(40000, context, 32))
        initiator.keyUpdate(context)
        responder.keyUpdate(context)
        assertContentEquals(initiator.prkExporter(), responder.prkExporter())
        assertEquals(EdhocPhase.PERSISTED, handshake.initiator.phase)
    }

    /** An ML-DSA credential: a CCS with an AKP COSE_Key under [kid], or a two-certificate chain. */
    private suspend fun credential(
        backend: CryptoBackend,
        type: KeyType,
        name: String,
        kid: Int,
        x509: Boolean,
    ): LocalCredential {
        val pair = backend.generateKeyPair(type)
        val kidBytes = byteArrayOf(kid.toByte())
        if (!x509) {
            val key = Fixtures.coseKey(type, pair.publicKey, kidBytes)
            val credential = AuthenticationCredential.ccs(CwtClaimsSet(name, key))
            return LocalCredential.signature(credential, CredentialIdentifier.KeyId(kidBytes), pair.privateKey)
        }
        val oid = if (type == KeyType.ML_DSA_44) TestCertificates.ML_DSA_44 else TestCertificates.ML_DSA_87
        val algorithm = TestCertificates.algorithm(oid)
        val leaf = TestCertificates.certificate(algorithm, pair.publicKey, name)
        val root = TestCertificates.certificate(algorithm, backend.generateKeyPair(type).publicKey, "pq root")
        val chain = CredentialIdentifier.X509Chain(listOf(leaf, root))
        return LocalCredential.signature(AuthenticationCredential.x509(leaf), chain, pair.privateKey)
    }
}
