package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.Stress
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/**
 * Rules of OSCORE that hold a second time elsewhere, or that matter only at a bound or when two messages meet, so that
 * the tests of the whole exchange pass without them. Each of these was found by taking the rule out.
 */
class OscoreEdgeCasesTest {
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val secret = ByteArray(16) { (it * 5).toByte() }
    private val clientSide = SecurityContextParameters(secret, senderId = byteArrayOf(1), recipientId = byteArrayOf(2))
    private val serverSide = SecurityContextParameters(secret, senderId = byteArrayOf(2), recipientId = byteArrayOf(1))
    private val crypto = PlainCrypto()

    private suspend fun client() = OscoreClient(ephemeralContext(clientSide, crypto))

    private suspend fun server() =
        OscoreServer(InMemoryContextRepository().apply { add(ephemeralContext(serverSide, crypto)) })

    private fun request(observe: Long? = null, body: Int = 0) = CoapMessage.request(CoapCode.POST) {
        if (observe != null) options { observe(observe) }
        payload = ByteArray(body)
    }

    private suspend fun OscoreClient.send(request: CoapMessage): ProtectedRequest =
        assertNotNull(protectRequest(request, peer))

    private fun partialIvOf(message: CoapMessage) =
        OscoreOptionValue.decode(assertNotNull(message.options.oscore)).partialIv

    /** §8.2 step 2 comes before decryption: a recorded request costs its receiver a lookup and no cryptography. */
    @Test
    fun rfc8613Section8_2AReplayIsRefusedBeforeItIsDecrypted() = runTest {
        val sent = client().send(request()).message
        val server = server()
        assertNotNull(server.unprotectRequest(sent, peer))
        assertEquals(1, crypto.decryptions)

        assertFailsWith<MessageSecurityException> { server.unprotectRequest(sent, peer) }
        assertEquals(1, crypto.decryptions, "a replay is not decrypted")
    }

    /**
     * §8.2 step 2: a repository that answers every 'kid' with the one context it has gives nobody else that context. A
     * 'kid' can be longer than an ID may be (§3.3), and then has no place in the nonce (§5.2).
     */
    @Test
    fun rfc8613Section8_2AContextIsForItsOwnRecipientIdOnly() = runTest {
        val context = ephemeralContext(serverSide, crypto)
        val server = OscoreServer({ _, _ -> context })
        val sent = client().send(request()).message
        val partialIv = partialIvOf(sent)
        for (length in 0..100) {
            val option = OscoreOptionValue(partialIv, kid = ByteArray(length) { 7 }, kidContext = null).encode()
            val forged = sent.toBuilder().apply { options { oscore(option) } }.build()
            val refused = assertFailsWith<MessageSecurityException>("$length bytes") {
                server.unprotectRequest(forged, peer)
            }
            assertEquals(OscoreError.CONTEXT_NOT_FOUND, assertIs<OscoreException>(refused.cause).error, "$length bytes")
        }
        assertEquals(0, crypto.decryptions)
        assertNotNull(server.unprotectRequest(sent, peer))
    }

    /** §7.4: two copies that both came before either was verified pass the first check, and the window decides again. */
    @Test
    fun rfc8613Section7_4CopiesDecryptedAtTheSameTimeAreAcceptedOnce() = runTest {
        val sent = client().send(request()).message
        val server = server()
        crypto.meetInDecrypt = 2

        val results = List(2) { async { runCatching { server.unprotectRequest(sent, peer) } } }.awaitAll()

        assertEquals(2, crypto.decryptions, "both were decrypted")
        assertEquals(1, results.count { it.isSuccess }, "accepted")
        val refusal = results.single { it.isFailure }.exceptionOrNull()
        assertEquals(OscoreError.REPLAY, assertIs<OscoreException>(refusal?.cause).error)
    }

    /**
     * §7.2.1: the numbers end at 2^40 - 1. However large the blocks a context reserves, the store never gets a limit
     * beyond them, since the next derivation could not take it and would fail instead of reporting an exhausted context.
     */
    @Test
    fun rfc8613Section7_2_1TheLastReservationEndsWithTheLastNumber() = runTest {
        val end = SecurityContext.MAX_SEQUENCE_NUMBER + 1
        val store = EphemeralSequenceNumberStore().apply { store(clientSide.name, end - 3) }
        val client = OscoreClient(SecurityContext.derive(clientSide, crypto, store, persistInterval = 64))
        repeat(3) { client.send(request()) }
        assertEquals(end, store.load(clientSide.name))

        val restarted = OscoreClient(SecurityContext.derive(clientSide, crypto, store, persistInterval = 64))
        for (exhausted in listOf(client, restarted)) {
            val refused = assertFailsWith<MessageSecurityException> { exhausted.send(request()) }
            assertEquals(OscoreError.SEQUENCE_EXHAUSTED, assertIs<OscoreException>(refused.cause).error)
        }
    }

    /** AES-CCM with a 13-byte nonce takes 65535 bytes (RFC 3610 §2): the code, the payload marker and the payload. */
    @Test
    fun rfc3610Section2AMessageOfTheGreatestLengthIsProtected() = runTest {
        val client = client()
        val longest = AeadAlgorithm.AES_CCM_16_64_128.maxPlaintextLength - 2
        val received = assertNotNull(server().unprotectRequest(client.send(request(body = longest)).message, peer))
        assertEquals(longest, received.message.payload.size)

        val refused = assertFailsWith<MessageSecurityException> { client.send(request(body = longest + 1)) }
        assertEquals(OscoreError.MESSAGE_TOO_LARGE, assertIs<OscoreException>(refused.cause).error)
    }

    /**
     * §8.4.2 is for observations: a server that answers a plain request, or one that ends an observation, with a
     * notification gets nothing through. The request takes its response afterwards.
     */
    @Test
    fun rfc8613Section8_4_2ANotificationNobodyRegisteredForIsRefused() = runTest {
        for (observe in listOf(null, 1L)) {
            val exchange = client().send(request(observe))
            val received = assertNotNull(server().unprotectRequest(exchange.message, peer))
            suspend fun respond(observe: Long?) = received.protectResponse(
                CoapMessage.response(received.message, CoapCode.CONTENT) {
                    if (observe != null) options { observe(observe) }
                },
            )
            for (value in listOf(5L, 6L)) {
                assertFailsWith<MessageSecurityException>("Observe $observe, notification $value") {
                    exchange.unprotectResponse(respond(value))
                }
            }
            assertEquals(CoapCode.CONTENT, exchange.verified(respond(null)).code)
        }
    }

    /** §8.3 step 3: whichever of several responses comes first, one alone may take the nonce of the request. */
    @Test
    fun rfc8613Section8_3ResponsesProtectedAtOnceHaveNoncesOfTheirOwn() = runTest {
        val client = client()
        val server = server()
        Stress.run(iterations = 60, parallelism = 1) {
            val received = assertNotNull(server.unprotectRequest(client.send(request()).message, peer))
            val response = CoapMessage.response(received.message, CoapCode.CONTENT)
            val partialIvs = Stress.race(*Array(4) { suspend { partialIvOf(received.protectResponse(response)) } })
                .map { it.getOrThrow()?.toList() }
            assertEquals(4, partialIvs.toSet().size, "$partialIvs")
        }
    }

    /** §7.4: a response that arrives several times at once, as a network may duplicate it, is one response. */
    @Test
    fun rfc8613Section7_4CopiesOfAResponseVerifiedAtOnceAreAcceptedOnce() = runTest {
        val client = client()
        val server = server()
        Stress.run(iterations = 200, parallelism = 1) {
            val exchange = client.send(request())
            val received = assertNotNull(server.unprotectRequest(exchange.message, peer))
            val response = received.protectResponse(CoapMessage.response(received.message, CoapCode.CONTENT))
            val results = Stress.race(*Array(4) { suspend { exchange.verified(response) } })
            assertEquals(1, results.count { it.isSuccess }, "copies accepted")
            results.mapNotNull { it.exceptionOrNull() }.forEach { assertIs<MessageSecurityException>(it) }
        }
    }

    /**
     * Real key derivation and an AEAD that only appends the nonce: these tests are about what OSCORE does around the
     * cipher. It counts decryptions, and can hold them until [meetInDecrypt] of them are under way.
     */
    private class PlainCrypto(private val real: CryptoBackend = DefaultCryptoBackend()) : CryptoBackend by real {
        // Only the tests on one thread read it.
        var decryptions = 0
        var meetInDecrypt = 0
        private val met = CompletableDeferred<Unit>()

        override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead = object : Aead {
            override val tagLength get() = nonceLength
            override val nonceLength get() = algorithm.nonceLength

            override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray) =
                plaintext + nonce

            override suspend fun decrypt(
                nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray,
            ): ByteArray {
                decryptions++
                if (decryptions >= meetInDecrypt) met.complete(Unit)
                if (meetInDecrypt > 0) met.await()
                assertContentEquals(nonce, ciphertext.copyOfRange(ciphertext.size - nonce.size, ciphertext.size))
                return ciphertext.copyOf(ciphertext.size - nonce.size)
            }
        }
    }
}
