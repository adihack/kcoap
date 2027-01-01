package dev.kcoap.coap.interop

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.observeWithRetry
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorUdpTransport
import java.util.Collections
import kotlin.random.Random
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.withIndex
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance

/**
 * The kcoap client against libcoap's `coap-server` (`-d 10` allows dynamic resources, and with `-e` a PUT is answered
 * with its body), over real UDP.
 * Skipped when docker or the `kcoap/libcoap` image is missing.
 */
@Tag("interop")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class KcoapClientAgainstLibcoapTest {
    private lateinit var server: Libcoap.Server
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /** Every message the client saw, for assertions on the wire. */
    private val wire: MutableList<Pair<String, CoapMessage>> = Collections.synchronizedList(mutableListOf())
    private val recorder = object : MessageInterceptor {
        override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage = message.also { wire += "out" to it }
        override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage = message.also { wire += "in" to it }
    }

    @BeforeAll
    fun startServer() {
        assumeTrue(Libcoap.isAvailable, "docker or ${Libcoap.IMAGE} not available")
        server = Libcoap.startServer("-d", "10", "-e", "-v", "4")
        awaitAnswer(server)
    }

    /** Waits until [server] answers pings. */
    private fun awaitAnswer(server: Libcoap.Server) = runBlocking {
        val probe = CoapEndpoint(
            KtorUdpTransport.bind("127.0.0.1"), scope,
            CoapEndpointConfig { parameters = TransmissionParameters(ackTimeout = 500.milliseconds, maxRetransmit = 0) },
        )
        val ready = (1..40).any { probe.ping(Endpoint.Udp("127.0.0.1", server.port)) }
        probe.close()
        check(ready) { "coap-server did not answer: ${server.logs()}" }
    }

    @AfterAll
    fun stopServer() {
        if (::server.isInitialized) server.close()
        scope.cancel()
    }

    private fun withClient(
        config: CoapClientConfig = CoapClientConfig.Default,
        interceptor: MessageInterceptor = recorder,
        parameters: TransmissionParameters = TransmissionParameters(),
        block: suspend (CoapClient) -> Unit,
    ) = runBlocking {
        wire.clear()
        val client = CoapClient(
            KtorUdpTransport.bind("127.0.0.1"), scope, config,
            CoapEndpointConfig {
                interceptors = listOf(interceptor)
                this.parameters = parameters
            },
        )
        try {
            withTimeout(60.seconds) { block(client) }
        } finally {
            client.close()
        }
    }

    @Test
    fun discoversTheResourcesOfWellKnownCore() = withClient { client ->
        val links = client.discover(server.uri)
        val time = links.single { it.target == "/time" }
        assertEquals(listOf("ticks"), time.resourceTypes)
        assertEquals(listOf("clock"), time.interfaces)
        assertEquals("Internal Clock", time.title)
        assertEquals(listOf(ContentFormat.TEXT_PLAIN), time.contentFormats)
        assertTrue(time.isObservable)
        assertTrue(links.any { it.target == "/example_data" })

        // RFC 6690 §4.1 filtering, done by libcoap.
        assertEquals(listOf("/time"), client.discover(server.uri, "rt=ticks").map { it.target })
    }

    @Test
    fun getsTheRootResourceConfirmableAndNonConfirmable() = withClient { client ->
        val response = client.get("${server.uri}/")
        assertEquals(CoapCode.CONTENT, response.code)
        assertTrue("libcoap" in response.payloadAsText())

        val non = client.get("${server.uri}/") { nonConfirmable() }
        assertEquals(CoapCode.CONTENT, non.code)
        assertTrue(wire.any { (direction, message) -> direction == "in" && message.type == CoapMessageType.NON && message.isResponse })
    }

    @Test
    fun putsGetsPostsAndDeletes() = withClient { client ->
        val put = client.put("${server.uri}/example_data", "hello from kcoap".encodeToByteArray(), ContentFormat.TEXT_PLAIN)
        assertTrue(put.code == CoapCode.CREATED || put.code == CoapCode.CHANGED, "PUT answered ${put.code}")
        assertEquals("hello from kcoap", client.get("${server.uri}/example_data").payloadAsText())
        assertEquals(CoapCode.METHOD_NOT_ALLOWED, client.post("${server.uri}/example_data", "x".encodeToByteArray()).code)

        // A dynamic resource (coap-server -d): created by PUT, gone after DELETE.
        assertEquals(CoapCode.CREATED, client.put("${server.uri}/kcoap-dynamic", "dynamic".encodeToByteArray()).code)
        assertEquals("dynamic", client.get("${server.uri}/kcoap-dynamic").payloadAsText())
        assertEquals(CoapCode.DELETED, client.delete("${server.uri}/kcoap-dynamic").code)
        assertEquals(CoapCode.NOT_FOUND, client.get("${server.uri}/kcoap-dynamic").code)
    }

    /** RFC 8132 §2.3.1 as libcoap reads it: the 4.15 that kcoap's server gives too. Our client builds no such one. */
    @Test
    fun rfc8132Section2_3_1LibcoapRefusesAFetchWithoutContentFormatAsWell() {
        val withoutFormat = object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage =
                message.toBuilder().options { remove(CoapOptions.CONTENT_FORMAT.number) }.build()
        }
        withClient(interceptor = withoutFormat) { client ->
            val response = client.fetch("${server.uri}/example_data", byteArrayOf(1), ContentFormat.OCTET_STREAM)
            assertEquals(CoapCode.UNSUPPORTED_CONTENT_FORMAT, response.code)
        }
        withClient { client ->
            assertTrue(client.fetch("${server.uri}/example_data", byteArrayOf(1), ContentFormat.OCTET_STREAM).isSuccess)
        }
    }

    /**
     * RFC 7967 §2.1: libcoap acknowledges a Confirmable request that wants no response, and the client is done then. What
     * libcoap answers to one that is Non-confirmable is nothing, so sending is all there is.
     */
    @Test
    fun rfc7967Section2_1LibcoapOnlyAcknowledgesWhatIsSentWithoutWantingAResponse() = withClient { client ->
        for (type in listOf(CoapMessageType.CON, CoapMessageType.NON)) {
            wire.clear()
            val text = "sent as $type"
            val request = CoapRequest.Builder(CoapCode.PUT, CoapUri.parse("${server.uri}/example_data")).apply {
                payload = text.encodeToByteArray()
                if (type == CoapMessageType.NON) nonConfirmable()
            }.build()

            assertNull(withTimeout(5.seconds) { client.send(request) }, "$type")

            assertEquals(26, wire.first { it.first == "out" }.second.options.noResponse)
            delay(500.milliseconds)
            val answers = wire.filter { it.first == "in" }.map { it.second }
            assertEquals(if (type == CoapMessageType.CON) listOf(CoapCode.EMPTY) else emptyList(), answers.map { it.code })
            assertEquals(text, client.get("${server.uri}/example_data").payloadAsText())
        }
    }

    @Test
    fun uploadsWithBlock1AndDownloadsWithBlock2() = withClient { client ->
        val random = Random(2)
        val body = ByteArray(3000) { ('a' + random.nextInt(26)).code.toByte() }
        val put = client.put("${server.uri}/example_data", body, ContentFormat.TEXT_PLAIN)
        assertTrue(put.isSuccess, "PUT answered ${put.code}")
        val uploads = wire.filter { it.first == "out" }.mapNotNull { it.second.options.block1 }
        assertEquals(listOf(0L, 1L, 2L), uploads.map { it.number })

        val download = client.get("${server.uri}/example_data")
        assertContentEquals(body, download.payload)
        val blocks = wire.filter { it.first == "in" }.mapNotNull { it.second.options.block2 }
        assertTrue(blocks.size >= 3, "downloaded in blocks: $blocks")
    }

    @Test
    fun rfc7959Section2_10UploadsWithIfNoneMatchOnTheFirstBlock() = withClient { client ->
        val body = ByteArray(3000) { ('a' + it % 26).code.toByte() }
        val put = client.put("${server.uri}/kcoap-once", body) { options { ifNoneMatch() } }
        assertEquals(CoapCode.CREATED, put.code)
        val blocks = wire.filter { it.first == "out" && it.second.options.block1 != null }.map { it.second.options.ifNoneMatch }
        assertEquals(listOf(true, false, false), blocks)
        assertContentEquals(body, client.get("${server.uri}/kcoap-once").payload)
        assertEquals(CoapCode.DELETED, client.delete("${server.uri}/kcoap-once").code)
    }

    /** libcoap keeps a response in blocks under the resource, the query and the Request-Tag. */
    @Test
    fun rfc9175Section3_5_2RequestsAtOnceGetTheirOwnAnswersInBlocks() = withClient { client ->
        val answers = coroutineScope {
            "abcd".map { letter ->
                async {
                    client.put("${server.uri}/example_data", ByteArray(900) { letter.code.toByte() }) {
                        options { block2(BlockOption(0, false, 2)) }
                    }
                }
            }.awaitAll()
        }

        assertEquals("abcd".map { 900 to setOf(it) }, answers.map { it.payloadSize to it.payloadAsText().toSet() })
        val requests = wire.filter { it.first == "out" && it.second.isRequest }.map { it.second.options }
        assertEquals(4, requests.map { options -> options.requestTags.map { it.toList() } }.toSet().size)
        assertTrue(requests.all { it.block1 == null }, "each request fits one message")
        val tagged = wire.filter { it.second.options.requestTags.isNotEmpty() }
        assertTrue(tagged.none { it.first == "in" }, "RFC 9175 §3.4: never in a response")
    }

    @Test
    fun negotiatesASmallBlockSizeEarly() = withClient(CoapClientConfig { preferredBlockSize = 64 }) { client ->
        val random = Random(3)
        val body = ByteArray(700) { ('a' + random.nextInt(26)).code.toByte() }
        assertTrue(client.put("${server.uri}/example_data", body).isSuccess)
        wire.clear()

        assertContentEquals(body, client.get("${server.uri}/example_data").payload)
        val blocks = wire.filter { it.first == "in" }.mapNotNull { it.second.options.block2 }
        assertEquals(11, blocks.size)
        assertTrue(blocks.all { it.size == 64 })
    }

    @Test
    fun observesTheClockAndDeregisters() = withClient { client ->
        val notifications = client.observe("${server.uri}/time").take(3).toList()
        assertEquals(3, notifications.size)
        assertTrue(notifications.all { it.code == CoapCode.CONTENT && it.payloadSize > 0 })
        delay(2.seconds)

        val observeValues = wire.filter { it.first == "in" }.mapNotNull { it.second.options.observe }
        assertEquals(observeValues.sorted(), observeValues)
        val requests = wire.filter { it.first == "out" && it.second.isRequest }.map { it.second }
        assertEquals(listOf(0L, 1L), requests.map { it.options.observe })
        assertEquals(requests[0].tokenHex, requests[1].tokenHex)
        val last = wire.last { it.first == "in" && it.second.isResponse }.second
        assertEquals(null, last.options.observe, "the deregistration is answered without Observe")
    }

    /**
     * RFC 7641 §4.1: libcoap puts the registration that comes again on the same token in place of the one before, so each
     * tick of its clock still comes once.
     */
    @Test
    fun rfc7641Section4_1LibcoapKeepsOneEntryForARegistrationSentAgain() = withClient { client ->
        client.observe("${server.uri}/time").withIndex().onEach { (index, _) ->
            if (index == 1) client.endpoint.networkChanged()
        }.take(5).collect()
        // The deregistration goes out after that.
        delay(1.seconds)

        val requests = wire.filter { it.first == "out" && it.second.isRequest }.map { it.second }
        assertEquals(listOf(0L, 0L, 1L), requests.map { it.options.observe })
        assertEquals(1, requests.map { it.tokenHex }.distinct().size)
        // All but the answers to the two registrations.
        val ticks = wire.filter { (direction, message) ->
            direction == "in" && message.options.observe != null && message.type != CoapMessageType.ACK
        }
        assertEquals(ticks.distinctBy { it.second.payload.decodeToString() }, ticks)
    }

    /** A server that restarts knows none of its observers, and counts its Observe values from the start. */
    @Test
    fun anObservationComesBackWhenLibcoapRestarts() {
        var restarting = Libcoap.startServer("-v", "4")
        val parameters = TransmissionParameters(ackTimeout = 500.milliseconds, maxRetransmit = 1)
        try {
            awaitAnswer(restarting)
            withClient(parameters = parameters) { client ->
                val interruptions = MutableStateFlow(emptyList<CoapException.Reason>())
                val states = MutableStateFlow(0)
                val request = CoapRequest(CoapCode.GET, CoapUri.parse("${restarting.uri}/time"))
                val observing = scope.launch {
                    client.observeWithRetry(request, pause = 1.seconds..2.seconds) { failure ->
                        interruptions.update { it + failure.reason }
                    }.collect { response -> if (response.isSuccess) states.update { it + 1 } }
                }
                states.first { it >= 3 }

                withContext(Dispatchers.IO) { restarting.close() }
                client.endpoint.networkChanged()
                interruptions.first { it.isNotEmpty() }
                val before = states.value
                restarting = withContext(Dispatchers.IO) { Libcoap.startServer("-v", "4", port = restarting.port) }

                states.first { it >= before + 3 }
                assertEquals(setOf(CoapException.Reason.TRANSMISSION_TIMEOUT), interruptions.value.toSet())
                observing.cancelAndJoin()
            }
        } finally {
            restarting.close()
        }
    }

    @Test
    fun waitsForASeparateResponse() = withClient { client ->
        val response = client.get("${server.uri}/async?1")
        assertEquals("done", response.payloadAsText())
        val incoming = wire.filter { it.first == "in" }.map { it.second }
        assertTrue(incoming.any { it.type == CoapMessageType.ACK && it.isEmpty }, "an Empty ACK first: $incoming")
        assertTrue(incoming.any { it.type == CoapMessageType.CON && it.code == CoapCode.CONTENT }, "then a separate response")
    }

    @Test
    fun pingsTheServer() = withClient { client ->
        assertTrue(client.ping(server.uri))
    }
}
