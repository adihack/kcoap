package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.AesBlockCipher
import dev.kcoap.crypto.AesCcm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * OSCORE and messages of more than 64 KiB, which RFC 8323 allows and AES-CCM with a 13-byte nonce does not: its
 * length field has two bytes (RFC 3610 §2), so one message protects at most 65535 bytes of code, options and
 * payload. Whatever Max-Message-Size the two sides announce, bodies arrive, in blocks that fit.
 */
class OscoreMessageSizeTest {
    /**
     * Real key derivation and AES-CCM over a toy block cipher, since only sizes matter here and WebCrypto takes a call
     * per block. [aead] is overridden with it: the delegate's own would go on using the delegate's cipher.
     */
    private val crypto: CryptoBackend = InstantCrypto(object : CryptoBackend by DefaultCryptoBackend() {
        override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead =
            AesCcm(aesBlockCipher(key), tagLength = algorithm.tagLength, nonceLength = algorithm.nonceLength)

        override suspend fun aesBlockCipher(key: ByteArray): AesBlockCipher = AesBlockCipher { block ->
            var state = 17
            ByteArray(block.size) { i ->
                state = state * 31 + block[i] + key[i % key.size]
                state.toByte()
            }
        }
    })
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()
    private val clientParameters = SecurityContextParameters(secret, senderId = byteArrayOf(0x0a), recipientId = byteArrayOf(0x0b))
    private val serverParameters = SecurityContextParameters(secret, senderId = byteArrayOf(0x0b), recipientId = byteArrayOf(0x0a))

    private val peer = Endpoint.Udp("192.0.2.1", 5683)

    private fun body(size: Int): ByteArray = ByteArray(size) { (it * 7 + it / 253).toByte() }

    private class Setup(val connections: InMemoryConnections, val config: CoapEndpointConfig, val stored: List<ByteArray>)

    private suspend fun TestScope.setup(maxMessageSize: Long, securityReserve: Int = 64): Setup {
        val connections = InMemoryConnections()
        val config = CoapEndpointConfig {
            timeSource = testScheduler.timeSource
            random = Random(1)
            reliable = ReliableTransportConfig(maxMessageSize = maxMessageSize)
        }
        val repository = InMemoryContextRepository().apply { add(ephemeralContext(serverParameters, crypto)) }
        val stored = mutableListOf<ByteArray>()
        val security = CoapServerConfig(security = OscoreServer(repository), securityReserve = securityReserve)
        CoapServer(listOf(connections.listen(5683)), backgroundScope, security, endpointConfig = config) {
            resource("body") {
                get { CoapResponse.content(stored.last(), ContentFormat.OCTET_STREAM) }
                put {
                    stored += payload
                    CoapResponse.changed()
                }
                resource("fresh") {
                    freshness = RequestFreshness(within = 30.seconds)
                    put {
                        stored += payload
                        CoapResponse.changed()
                    }
                }
            }
        }
        return Setup(connections, config, stored)
    }

    private suspend fun TestScope.client(setup: Setup, isProtected: Boolean = true, reserve: Int = 64): CoapClient {
        val oscore = if (isProtected) OscoreClient(ephemeralContext(clientParameters, crypto)) else null
        val config = CoapClientConfig {
            security = oscore
            securityReserve = reserve
        }
        return CoapClient(listOf(setup.connections.connector), backgroundScope, config, endpointConfig = setup.config)
    }

    @Test
    fun rfc8323Section6BodiesArriveWhateverMaxMessageSizeTheSidesAnnounce() = runTest {
        for (maxMessageSize in listOf(64L * 1024 + 512, 1024L * 1024)) {
            val setup = setup(maxMessageSize)
            val client = client(setup)
            for (size in listOf(60_000, 65_535, 65_536, 200_000)) {
                assertEquals(CoapCode.CHANGED, client.put(URI, body(size)).code, "PUT of $size bytes, $maxMessageSize")
                assertContentEquals(body(size), setup.stored.last(), "PUT of $size bytes, $maxMessageSize")
                assertContentEquals(body(size), client.get(URI).payload, "GET of $size bytes, $maxMessageSize")
            }
        }
    }

    /**
     * RFC 9175 §2.3: the bytes kept free for OSCORE hold the Echo value of a repeated request too, so a body that just fits
     * one message without it still does.
     */
    @Test
    fun aFreshResourceTakesBodiesThatFillTheirMessage() = runTest {
        val setup = setup(maxMessageSize = 1152)
        val client = client(setup)
        val sizes = (1040..1160).toList()

        for (size in sizes) assertEquals(CoapCode.CHANGED, client.put("$URI/fresh", body(size)).code, "$size bytes")

        assertEquals(sizes, setup.stored.map { it.size })
    }

    /** RFC 8613 §8.2 step 6: a ciphertext no AES-CCM-16-64-128 sender can have made is answered like any forgery. */
    @Test
    fun rfc8613Section8_2AnOversizedCiphertextIsAFailedDecryption() = runTest {
        val setup = setup(maxMessageSize = 1024L * 1024)
        val option = OscoreOptionValue(partialIv = byteArrayOf(5), kid = clientParameters.senderId).encode()
        val forged = CoapRequest.Builder(CoapCode.POST, CoapUri.parse(URI)).apply { payload = ByteArray(65_600) }
            .options { oscore(option) }.build()

        val answer = client(setup, isProtected = false).request(forged)

        assertEquals(CoapCode.BAD_REQUEST, answer.code)
        assertEquals("Decryption failed", answer.payloadAsText())
    }

    @Test
    fun rfc8613Section8_4AnOversizedCiphertextInAResponseIsDropped() = runTest {
        val exchange = assertNotNull(OscoreClient(ephemeralContext(clientParameters, crypto)).protectRequest(request(0), peer))
        val forged = CoapMessage.Builder().apply {
            code = CoapCode.CHANGED
            options { oscore(ByteArray(0)) }
            payload = ByteArray(65_600)
        }.build()

        assertFailsWith<MessageSecurityException> { exchange.unprotectResponse(forged) }
    }

    /**
     * Where the stack was told to leave no room for message security, a message can still be too long. It is
     * refused before it takes a sequence number, with an exception that names the algorithm and its limit.
     */
    @Test
    fun aRequestTheAlgorithmCannotTakeIsRefusedWithAReason() = runTest {
        val context = ephemeralContext(clientParameters, crypto)
        val client = OscoreClient(context)

        val refused = assertFailsWith<MessageSecurityException> { client.protectRequest(request(70_000), peer) }

        val message = refused.message.orEmpty()
        assertTrue("AES_CCM_16_64_128" in message && "65535" in message, message)
        assertEquals(OscoreError.MESSAGE_TOO_LARGE, assertIs<OscoreException>(refused.cause).error)
        val next = assertNotNull(client.protectRequest(request(0), peer)).message
        assertContentEquals(byteArrayOf(0), OscoreOptionValue.decode(assertNotNull(next.options.oscore)).partialIv)
    }

    @Test
    fun aClientToldToReserveNothingReportsAMessageThatIsTooLong() = runTest {
        val setup = setup(maxMessageSize = 1024L * 1024, securityReserve = 0)
        val failure = assertFailsWith<CoapException> { client(setup, reserve = 0).put(URI, body(70_000)) }

        assertEquals(CoapException.Reason.SECURITY, failure.reason)
        assertTrue("65535" in failure.message.orEmpty(), failure.message)
        assertTrue(setup.stored.isEmpty())
    }

    /** The other direction: the client hears of the failure at once, and the connection serves the next request. */
    @Test
    fun aServerToldToReserveNothingReportsAResponseThatIsTooLong() = runTest {
        val setup = setup(maxMessageSize = 1024L * 1024, securityReserve = 0)
        val client = client(setup)
        client.put(URI, body(70_000))

        val failure = assertFailsWith<CoapException> { client.get(URI) }

        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, failure.response?.code)
        client.put(URI, body(60_000))
        assertContentEquals(body(60_000), client.get(URI).payload)
    }

    private fun request(size: Int): CoapMessage = CoapMessage.Builder().apply {
        code = CoapCode.PUT
        options { uriPathSegments(listOf("body")) }
        payload = body(size)
    }.build()

    private companion object {
        const val URI = "coap+tcp://127.0.0.1:5683/body"
    }
}
