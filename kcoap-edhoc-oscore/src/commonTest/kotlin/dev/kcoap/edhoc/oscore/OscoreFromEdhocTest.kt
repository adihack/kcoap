package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.common.readUnsigned
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocResponder
import dev.kcoap.edhoc.EdhocSession
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreException
import dev.kcoap.oscore.OscoreOptionValue
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.oscore.SequenceNumberStore
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** RFC 9528 Appendix A.1: the OSCORE parameters and context of an EDHOC session, and resuming them. */
class OscoreFromEdhocTest {
    private val crypto = DefaultCryptoBackend()
    private val peer = Endpoint.Udp("192.0.2.9", 5683)

    /** A store that stands in for a durable one, such as a file: any store but the ephemeral one. */
    private class DurableStore : SequenceNumberStore {
        val values = mutableMapOf<String, Long>()
        override suspend fun load(contextName: String): Long? = values[contextName]
        override suspend fun store(contextName: String, limit: Long) {
            values[contextName] = limit
        }
    }

    /** A loopback handshake, message_1 to message_3, that derives no context: both sides' sessions. */
    private suspend fun handshake(
        suite: CipherSuite = CipherSuite.SUITE_0,
        crypto: CryptoBackend = this.crypto,
    ): Pair<EdhocSession, EdhocSession> {
        val peers = Peers.signing(crypto, suite)
        val initiator = EdhocInitiator(peers.initiatorConfig(listOf(suite)), crypto)
        val responder = EdhocResponder(peers.responderConfig(listOf(suite)), crypto)
        responder.processMessage1(initiator.createMessage1())
        initiator.processMessage2(responder.createMessage2())
        val (message3, initiatorSession) = initiator.createMessage3()
        return initiatorSession to responder.processMessage3(message3)
    }

    private fun request() = CoapMessage.request(CoapCode.GET) {
        messageId = 3
        token = byteArrayOf(0x17)
        options { uriPath("temp") }
    }

    private fun partialIvOf(message: CoapMessage): Long =
        OscoreOptionValue.decode(message.options.oscore!!).partialIv!!.readUnsigned()

    private suspend fun serverFor(context: SecurityContext) =
        OscoreServer(InMemoryContextRepository().apply { add(context) })

    private fun ByteArray.isWiped() = all { it == 0.toByte() }

    /** RFC 9528 Appendix A.1, Table 14: exporter labels 0 and 1, the application algorithms, C_R and C_I as IDs. */
    @Test
    fun parametersComeFromTheExporterAndTheConnectionIdentifiers() = runTest {
        val (initiator, _) = handshake()
        val parameters = initiator.oscoreParameters()
        assertContentEquals(initiator.exporter(0, ByteArray(0), 16), parameters.masterSecret())
        assertContentEquals(initiator.exporter(1, ByteArray(0), 8), parameters.masterSalt())
        assertContentEquals(initiator.responderConnectionIdentifier.bytes, parameters.senderId)
        assertContentEquals(initiator.initiatorConnectionIdentifier.bytes, parameters.recipientId)
        assertEquals(initiator.cipherSuite.appAead, parameters.aeadAlgorithm)
        assertEquals(initiator.cipherSuite.appHash, parameters.hkdfAlgorithm)
        assertEquals(32, initiator.oscoreParameters(keyLength = 32, saltLength = 4).masterSecret().size)
    }

    /**
     * RFC 9528 Appendix A.1: "The AEAD Algorithm SHALL be the application AEAD algorithm of the selected cipher suite",
     * "The HKDF Algorithm SHALL be the one based on the application hash algorithm", and "By default, oscore_key_length is
     * the key length (in bytes) of the application AEAD Algorithm [...] oscore_salt_length has value 8". The numbers are
     * the last two of each suite in Table 6, and the key length of that AEAD (RFC 9053 §4).
     */
    @Test
    fun rfc9528AppendixA1EverySuiteGivesItsApplicationAlgorithms() = runTest {
        val expected = mapOf(
            CipherSuite.SUITE_0 to Triple(10, -16, 16),
            CipherSuite.SUITE_1 to Triple(10, -16, 16),
            CipherSuite.SUITE_2 to Triple(10, -16, 16),
            CipherSuite.SUITE_3 to Triple(10, -16, 16),
            CipherSuite.SUITE_4 to Triple(24, -16, 32),
            CipherSuite.SUITE_5 to Triple(24, -16, 32),
            CipherSuite.SUITE_6 to Triple(1, -16, 16),
            CipherSuite.SUITE_24 to Triple(3, -43, 32),
        )
        assertEquals(CipherSuite.registered.filter { it.isImplemented }.toSet(), expected.keys)
        // WebCrypto has no ChaCha20/Poly1305.
        val suites = expected.keys.filter { it.isSupportedBy(crypto, EdhocMethod.SIGNATURE_SIGNATURE) }
        assertTrue(suites.size >= 6, "$suites")
        for (suite in suites) {
            val (aead, hkdf, keyLength) = expected.getValue(suite)
            val (initiator, responder) = handshake(suite)
            val ofClient = initiator.oscoreParameters()
            val ofServer = responder.oscoreParameters()
            for (parameters in listOf(ofClient, ofServer)) {
                assertEquals(aead, parameters.aeadAlgorithm.coseId, "$suite")
                assertEquals(hkdf, parameters.hkdfAlgorithm.coseId, "$suite")
                assertEquals(keyLength, parameters.masterSecret().size, "$suite")
                assertEquals(8, parameters.masterSalt().size, "$suite")
            }
            assertContentEquals(ofClient.masterSecret(), ofServer.masterSecret(), "$suite")
            assertContentEquals(ofClient.masterSalt(), ofServer.masterSalt(), "$suite")
            assertExchange(initiator.oscoreContext(crypto), responder.oscoreContext(crypto))
        }
    }

    private suspend fun assertExchange(client: SecurityContext, server: SecurityContext) {
        val request = OscoreClient(client).protectRequest(request(), peer)!!
        val received = serverFor(server).unprotectRequest(request.message, peer)!!
        assertEquals(listOf("temp"), received.message.options.uriPath)
        val response = CoapMessage.build { code = CoapCode.CONTENT }
        assertEquals(CoapCode.CONTENT, request.verified(received.protectResponse(response)).code)
    }

    /**
     * Appendix A.1: "The Initiator and Responder MAY agree out-of-band on a longer oscore_key_length than the default and on
     * shorter or longer than the default oscore_salt_length."
     */
    @Test
    fun rfc9528AppendixA1OtherLengthsWorkWhenBothSidesHaveThem() = runTest {
        val (initiator, responder) = handshake()
        for ((keyLength, saltLength) in listOf(16 to 1, 17 to 7, 32 to 8, 64 to 32)) {
            val client = initiator.oscoreContext(crypto, keyLength = keyLength, saltLength = saltLength)
            val server = responder.oscoreContext(crypto, keyLength = keyLength, saltLength = saltLength)
            val parameters = responder.oscoreParameters(keyLength, saltLength)
            assertEquals(keyLength, parameters.masterSecret().size)
            assertEquals(saltLength, parameters.masterSalt().size)
            assertExchange(client, server)
        }
        val longer = initiator.oscoreContext(crypto, keyLength = 32)
        val request = OscoreClient(longer).protectRequest(request(), peer)!!
        val server = serverFor(responder.oscoreContext(crypto))
        assertFailsWith<MessageSecurityException>("they have to agree") {
            server.unprotectRequest(request.message, peer)
        }
        assertFailsWith<IllegalArgumentException>("shorter") { initiator.oscoreParameters(keyLength = 15) }
        assertFailsWith<IllegalArgumentException>("shorter") { initiator.oscoreContext(crypto, keyLength = 15) }
    }

    /** RFC 8613 §3.1: "An HMAC-based key derivation function (HKDF, [RFC5869])". SHAKE256 of suite 25 has none. */
    @Test
    fun rfc8613Section3_1ASuiteWithoutAnHmacBasedHashIsRefused() {
        val failure = assertFailsWith<IllegalArgumentException> { requireHkdf(CipherSuite.SUITE_25) }
        assertTrue("Suite 25" in failure.message.orEmpty(), failure.message)
        for (suite in CipherSuite.registered.filter { it.isImplemented } + CipherSuite.SUITE_PQC_1) requireHkdf(suite)
    }

    @Test
    fun parametersWipeTheExporterOutputsAndKeepTheirOwnCopies() = runTest {
        val (initiator, _) = handshake()
        val exported = mutableListOf<ByteArray>()
        val parameters = initiator.oscoreParametersFrom(
            exportMasterSecret = { initiator.oscoreMasterSecret().also { exported += it } },
            exportMasterSalt = { initiator.oscoreMasterSalt().also { exported += it } },
        )
        assertEquals(listOf(16, 8), exported.map { it.size }, "the Master Secret, then the Master Salt")
        assertTrue(exported.all { it.isWiped() }, "both exporter outputs are wiped")
        assertContentEquals(initiator.oscoreMasterSecret(), parameters.masterSecret())
        assertContentEquals(initiator.oscoreMasterSalt(), parameters.masterSalt())
        assertFalse(parameters.masterSecret().isWiped())
    }

    @Test
    fun theParametersOfAContextAreDestroyedWithOrWithoutIt() = runTest {
        val (initiator, _) = handshake()
        val used = initiator.oscoreParameters()
        initiator.oscoreContextFrom(used, crypto, EphemeralSequenceNumberStore())
        assertFailsWith<IllegalStateException>("the context has its keys") { used.masterSecret() }

        val refused = initiator.oscoreParameters()
        val failing = object : SequenceNumberStore {
            override suspend fun load(contextName: String): Long? = error("no store")

            override suspend fun store(contextName: String, limit: Long) = Unit
        }
        val error = assertFailsWith<OscoreException> { initiator.oscoreContextFrom(refused, crypto, failing) }
        assertEquals("Security context not derived: no store", error.message)
        assertFailsWith<IllegalStateException>("there is no context") { refused.masterSecret() }
    }

    @Test
    fun aFailedSaltExportStillWipesTheMasterSecret() = runTest {
        val (initiator, _) = handshake()
        lateinit var secret: ByteArray
        assertFailsWith<IllegalStateException> {
            initiator.oscoreParametersFrom(
                exportMasterSecret = { initiator.oscoreMasterSecret().also { secret = it } },
                exportMasterSalt = { throw IllegalStateException("export failed") },
            )
        }
        assertTrue(secret.isWiped(), "the exported Master Secret is wiped")
        // The public path: the exporter rejects an empty output (RFC 9528 §4.2.1).
        assertFailsWith<IllegalArgumentException> { initiator.oscoreParameters(saltLength = 0) }
    }

    /**
     * EDHOC keys are new, so the context trusts its replay window even with a durable store that already
     * knows the name. Under [dev.kcoap.oscore.FreshnessPolicy.AUTO] it would challenge the first request,
     * which breaks the combined request of RFC 9668.
     */
    @Test
    fun theContextTrustsItsWindowWithADurableStoreToo() = runTest {
        val (initiator, responder) = handshake()
        val store = DurableStore().apply { values[responder.oscoreParameters().name] = 640 }
        val serverContext = responder.oscoreContext(crypto, store)
        assertEquals(640, serverContext.peekSequenceNumber(), "resumes from the stored value (RFC 8613 Appendix B.1.1)")

        val request = OscoreClient(initiator.oscoreContext(crypto)).protectRequest(request(), peer)!!
        val verified = serverFor(serverContext).unprotectRequest(request.message, peer)!!
        assertNull(verified.challenge, "the first request is processed, not challenged")
        assertEquals(listOf("temp"), verified.message.options.uriPath)
    }

    /**
     * The documented way to resume an EDHOC-derived context after a restart (RFC 8613 Appendix B.1): it
     * used a durable store from its first derivation, and is derived again from the persisted parameters
     * and that store. The client resumes above every Partial IV it used; the restarted server challenges
     * the first request, because its replay window is gone, and accepts the answer.
     */
    @Test
    fun persistedParametersResumeFromTheStoreTheContextUsedFromTheStart() = runTest {
        val (initiator, responder) = handshake()
        val clientStore = DurableStore()
        val serverStore = DurableStore()
        val client = OscoreClient(initiator.oscoreContext(crypto, clientStore))
        val server = serverFor(responder.oscoreContext(crypto, serverStore))
        val usedBefore = List(70) {
            val protected = client.protectRequest(request(), peer)!!
            assertNull(server.unprotectRequest(protected.message, peer)!!.challenge)
            partialIvOf(protected.message)
        }
        val persistedClient: SecurityContextParameters = initiator.oscoreParameters()
        val persistedServer: SecurityContextParameters = responder.oscoreParameters()

        // Restart: the EDHOC sessions and the contexts are gone; the parameters and the stores remain.
        val resumedClient = OscoreClient(SecurityContext.derive(persistedClient, crypto, clientStore))
        val restartedServer = serverFor(SecurityContext.derive(persistedServer, crypto, serverStore))

        val first = resumedClient.protectRequest(request(), peer)!!
        val resumedAt = partialIvOf(first.message)
        assertTrue(resumedAt > usedBefore.max(), "$resumedAt is above every Partial IV used before the restart")
        val challenged = restartedServer.unprotectRequest(first.message, peer)!!
        val challenge = assertNotNull(challenged.challenge, "the restarted server requires the Echo proof (B.1.2)")
        val echo = first.verified(challenged.protectResponse(challenge)).options.echo!!

        val answer = resumedClient.protectRequest(request().toBuilder().options { echo(echo) }.build(), peer)!!
        assertNull(restartedServer.unprotectRequest(answer.message, peer)!!.challenge, "the Echo proves freshness")
    }
}
