package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.ReliableStreamDecoder
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.RawPeer
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.Signal
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The client's error contract (CoapClient KDoc, "Errors"): every runtime failure is a [CoapException] whose
 * reason says what failed, with the lower layer's exception as cause; `IllegalArgumentException` only for
 * mistakes of the caller; cancellation is never translated.
 */
class ClientErrorContractTest {
    /** A datagram transport whose close waits for [gate], so a test can act while the endpoint is closing. */
    private class SlowClosingTransport(private val inner: DatagramTransport) : DatagramTransport by inner {
        val gate = CompletableDeferred<Unit>()

        override suspend fun close() {
            gate.await()
            inner.close()
        }
    }

    @Test
    fun anExchangeOpenedWhileTheEndpointClosesFailsWithClosedAtOnce() = runTest {
        val fixture = StackFixture(this)
        val transport = SlowClosingTransport(fixture.transport())
        val endpoint = CoapEndpoint(transport, backgroundScope, fixture.endpointConfig())
        val resolving = CompletableDeferred<Unit>()
        val resolved = CompletableDeferred<Unit>()
        val resolver = EndpointResolver { uri ->
            resolving.complete(Unit)
            resolved.await()
            EndpointResolver.Default.resolve(uri)
        }
        val client = CoapClient(endpoint, CoapClientConfig { this.resolver = resolver })
        // The request starts while the endpoint is open, and opens its exchange only once close() is under way.
        val pending = async { runCatching { client.get("coap://127.0.0.1:9/x") } }
        resolving.await()
        val closing = launch { endpoint.close() }
        runCurrent()
        assertTrue(endpoint.isClosed)
        assertFalse(closing.isCompleted, "close() still waits for its transport")

        val started = fixture.now
        resolved.complete(Unit)
        val error = assertIs<CoapException>(pending.await().exceptionOrNull())
        assertEquals(CoapException.Reason.CLOSED, error.reason)
        assertEquals(started, fixture.now, "at once, not after a timeout")
        assertEquals(0, endpoint.exchangeCount(), "nothing was registered after the exchanges were failed")
        assertTrue(fixture.traffic.isEmpty(), "nothing was sent")

        transport.gate.complete(Unit)
        closing.join()
    }

    @Test
    fun callsAfterCloseFailWithClosedWithoutResolvingTheHost() = runTest {
        val fixture = StackFixture(this)
        var lookups = 0
        val resolver = EndpointResolver { uri ->
            lookups++
            EndpointResolver.Default.resolve(uri)
        }
        val client = fixture.client(CoapClientConfig { this.resolver = resolver })
        client.endpoint.close()

        val reasons = listOf(
            assertFailsWith<CoapException> { client.get("coap://example.com/x") },
            assertFailsWith<CoapException> { client.ping("coap://example.com") },
            assertFailsWith<CoapException> { client.observe("coap://example.com/x").collect() },
            assertFailsWith<CoapException> { client.discover("coap://example.com") },
        ).map { it.reason }
        assertEquals(List(4) { CoapException.Reason.CLOSED }, reasons)
        assertEquals(0, lookups, "a closed endpoint looks nothing up")
    }

    /** RFC 8323 §5.4: a Ping whose connection is still being opened when the endpoint closes fails like it. */
    @Test
    fun aReliablePingWaitingForItsConnectionWhenTheEndpointClosesFailsWithClosed() = runTest {
        val fixture = ReliableFixture(this)
        val connecting = CompletableDeferred<Unit>()
        val connector = object : Connector by fixture.connections.connector {
            override suspend fun connect(peer: Endpoint): Connection {
                connecting.complete(Unit)
                awaitCancellation()
            }
        }
        val endpoint = CoapEndpoint(backgroundScope, fixture.endpointConfig(), connectors = listOf(connector))
        val client = CoapClient(endpoint)
        val ping = async { runCatching { client.ping(fixture.uri()) } }
        connecting.await()

        val started = fixture.now
        endpoint.close()
        val error = assertIs<CoapException>(ping.await().exceptionOrNull())
        assertEquals(CoapException.Reason.CLOSED, error.reason)
        assertEquals(started, fixture.now, "at once, not after the connect timeout")
    }

    /** RFC 8323 §5.4: a Ping waiting for its Pong when the endpoint closes fails like it, as a datagram ping does. */
    @Test
    fun aReliablePingWaitingForItsPongWhenTheEndpointClosesFailsWithClosed() = runTest {
        val fixture = ReliableFixture(this)
        val listener = fixture.listen()
        launch {
            // A peer that sends its CSM and never answers a Ping.
            val connection = listener.accept() as InMemoryByteStream
            connection.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(null, false).toMessage()))
        }
        val endpoint = fixture.endpoint()
        val ping = async { runCatching { endpoint.ping(Endpoint.Tcp("127.0.0.1", 5683)) } }
        runCurrent()
        assertEquals(1, fixture.sent(CoapCode.PING, byServer = false).size, "the Ping is out")

        val started = fixture.now
        endpoint.close()
        val error = assertIs<CoapException>(ping.await().exceptionOrNull())
        assertEquals(CoapException.Reason.CLOSED, error.reason)
        assertEquals(started, fixture.now, "at once, not after the ping timeout")
    }

    /** RFC 7252 §6.2: `coaps` datagrams MUST be secured with DTLS, which kcoap does not have yet. */
    @Test
    fun rfc7252Section6_2ACoapsRequestWithoutDtlsIsRefusedBeforeAnythingIsSent() = runTest {
        val fixture = StackFixture(this)
        var lookups = 0
        val resolver = EndpointResolver { uri ->
            lookups++
            EndpointResolver.Default.resolve(uri)
        }
        val client = fixture.client(CoapClientConfig { this.resolver = resolver })

        val errors = listOf(
            assertFailsWith<CoapException> { client.get("coaps://127.0.0.1/x") },
            assertFailsWith<CoapException> { client.post("coaps://127.0.0.1:5684/x", "secret".encodeToByteArray()) },
            assertFailsWith<CoapException> { client.ping("coaps://127.0.0.1") },
            assertFailsWith<CoapException> { client.observe("coaps://127.0.0.1/x").collect() },
            assertFailsWith<CoapException> { client.discover("coaps://127.0.0.1") },
        )
        assertEquals(List(5) { CoapException.Reason.TRANSPORT_UNAVAILABLE }, errors.map { it.reason })
        assertTrue("coaps needs DTLS" in errors.first().message.orEmpty(), errors.first().message)
        assertTrue(fixture.traffic.isEmpty(), "nothing went out in plaintext")
        assertEquals(0, lookups, "refused before the host is resolved")
        assertEquals(0, client.endpoint.exchangeCount())
    }

    @Test
    fun aResolverThatFailsAtRuntimeGivesUnresolvedHostWithItsFailureAsCause() = runTest {
        val fixture = StackFixture(this)
        val outage = IllegalStateException("No network")
        val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { throw outage } })

        val error = assertFailsWith<CoapException> { client.get("coap://sensor.example/x") }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, error.reason)
        assertSame(outage, error.cause)
        assertTrue("sensor.example" in error.message.orEmpty(), error.message)
        assertTrue(fixture.traffic.isEmpty())
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, assertFailsWith<CoapException> { client.ping("coap://sensor.example") }.reason)
    }

    @Test
    fun aResolverFollowingTheContractIsPassedOnUnchanged() = runTest {
        val fixture = StackFixture(this)
        val unresolved = CoapException("No address for sensor.example", CoapException.Reason.UNRESOLVED_HOST)
        val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { throw unresolved } })
        assertSame(unresolved, assertFailsWith<CoapException> { client.get("coap://sensor.example/x") })
    }

    /** The host may be text a user typed, so a name without a resolver for it fails like any other unknown host. */
    @Test
    fun aHostNameGivenToTheDefaultResolverIsUnresolvedHost() = runTest {
        val fixture = StackFixture(this)
        val client = fixture.client()

        val errors = listOf(
            assertFailsWith<CoapException> { client.get("coap://sensor.example/x") },
            assertFailsWith<CoapException> { client.ping("coap://sensor.example") },
            assertFailsWith<CoapException> { client.discover("coap://sensor.example") },
            assertFailsWith<CoapException> { client.observe("coap://sensor.example/x").collect() },
        )

        assertEquals(List(4) { CoapException.Reason.UNRESOLVED_HOST }, errors.map { it.reason })
        assertTrue("DnsEndpointResolver" in errors.first().message.orEmpty(), errors.first().message)
        assertTrue(fixture.traffic.isEmpty())
    }

    /** As `java.net.IDN.toASCII` does for a name with a label that is too long. */
    @Test
    fun aHostTheResolverRefusesAsAnIllegalArgumentIsUnresolvedHost() = runTest {
        val fixture = StackFixture(this)
        val refusal = IllegalArgumentException("The label in the input is too long")
        val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { throw refusal } })

        val error = assertFailsWith<CoapException> { client.get("coap://sensor.example/x") }

        assertEquals(CoapException.Reason.UNRESOLVED_HOST, error.reason)
        assertSame(refusal, error.cause)
    }

    @Test
    fun aCancelledLookupIsNotAResolverFailure() = runTest {
        val fixture = StackFixture(this)
        val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { awaitCancellation() } })
        assertNull(withTimeoutOrNull(1.seconds) { client.get("coap://sensor.example/x") })
    }

    /**
     * A lookup that times out in its own `withTimeout`, as a DNS resolver's does, is a failed lookup: the caller is
     * still active, so a `CancellationException` would end its coroutine without a word.
     */
    @Test
    fun aLookupThatTimesOutOnItsOwnIsUnresolvedHost() = runTest {
        val fixture = StackFixture(this)
        val client = fixture.client(CoapClientConfig { resolver = EndpointResolver { withTimeout(1.seconds) { awaitCancellation() } } })

        val error = assertFailsWith<CoapException> { client.get("coap://sensor.example/x") }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, error.reason)
        assertIs<TimeoutCancellationException>(error.cause)
        assertTrue("sensor.example" in error.message.orEmpty(), error.message)
        assertTrue(fixture.traffic.isEmpty())
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, assertFailsWith<CoapException> { client.ping("coap://sensor.example") }.reason)
    }

    @Test
    fun anyFailureOfTheSecurityLayerIsSecurityWithItsCause() = runTest {
        val fixture = StackFixture(this)
        // As a sequence-number store that fails with an exception of its own while OSCORE protects.
        val storeFailure = IllegalStateException("Sequence number store unavailable")
        val security = object : SimpleClientSecurity {
            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): Nothing =
                throw storeFailure
        }
        val client = fixture.client(CoapClientConfig { this.security = security })

        val error = assertFailsWith<CoapException> { client.get("coap://127.0.0.1:9/x") }
        assertEquals(CoapException.Reason.SECURITY, error.reason)
        assertSame(storeFailure, error.cause)
        assertTrue(fixture.traffic.isEmpty(), "nothing was sent")
        assertEquals(0, client.endpoint.exchangeCount())
        val observing = assertFailsWith<CoapException> { client.observe("coap://127.0.0.1:9/x").collect() }
        assertEquals(CoapException.Reason.SECURITY, observing.reason)
    }

    /** A security layer whose own `withTimeout` expires, as a slow sequence-number store's may, failed to protect. */
    @Test
    fun aProtectionThatTimesOutOnItsOwnIsSecurity() = runTest {
        val fixture = StackFixture(this)
        val security = object : SimpleClientSecurity {
            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): Nothing =
                withTimeout(1.seconds) { awaitCancellation() }
        }
        val client = fixture.client(CoapClientConfig { this.security = security })

        val error = assertFailsWith<CoapException> { client.get("coap://127.0.0.1:9/x") }
        assertEquals(CoapException.Reason.SECURITY, error.reason)
        assertIs<TimeoutCancellationException>(error.cause)
        assertTrue(fixture.traffic.isEmpty(), "nothing was sent")
        assertEquals(0, client.endpoint.exchangeCount())
    }

    /**
     * A server on a connection that takes and sends BERT blocks (RFC 8323 §6) of nearly [MESSAGE_SIZE] bytes, so a body
     * reaches the end of the block numbers after a few messages: it answers every request with [answer].
     */
    private suspend fun TestScope.bertServer(fixture: ReliableFixture, answer: (CoapMessage) -> CoapMessage) {
        val listener = fixture.listen()
        backgroundScope.launch {
            val connection = listener.accept() as InMemoryByteStream
            connection.write(ReliableMessageCodec.Tcp.encode(Signal.Csm(MESSAGE_SIZE, true).toMessage()))
            val decoder = ReliableStreamDecoder(MESSAGE_SIZE)
            val buffer = ByteArray(MESSAGE_SIZE.toInt())
            while (true) {
                val count = connection.read(buffer, 0, buffer.size)
                if (count < 0) break
                decoder.feed(buffer.copyOf(count)).filter { it.isRequest }.forEach { connection.write(ReliableMessageCodec.Tcp.encode(answer(it))) }
            }
        }
    }

    private fun ReliableFixture.bertClient(configure: CoapClientConfig.Builder.() -> Unit = {}): CoapClient = client(
        CoapClientConfig(configure),
        endpointConfig(ReliableTransportConfig(maxMessageSize = MESSAGE_SIZE)).toBuilder()
            .apply { loggerFactory = LoggerFactory(LogConfig.build { sink = LogSink.None }) }.build(),
    )

    /**
     * RFC 7959 §2.2: a block number has 20 bits, so blocks of 16 bytes end at 16 MiB. The server chooses the size
     * (§2.3), and one that asks for 16 bytes in the middle of a larger upload is no mistake of the caller.
     */
    @Test
    fun rfc7959Section2_2AnUploadCutTooSmallToNumberFailsWithCoapException() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        var requests = 0
        bertServer(fixture) { request ->
            requests++
            val block = request.options.block1!!
            CoapMessage.response(request, CoapCode.CONTINUE) { options { block1(BlockOption(block.number, true, if (requests == 5) 0 else 7)) } }
        }
        val error = assertFailsWith<CoapException> { fixture.bertClient().put(fixture.uri("/x"), ByteArray(20 * MIB)) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason)
        assertEquals(5, requests, "nothing more was sent")
    }

    /** The same for a download: the last block that has a number promises one more. */
    @Test
    fun rfc7959Section2_2ADownloadWhoseNextBlockHasNoNumberFailsWithCoapException() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val last = 16 * MIB - 16
        bertServer(fixture) { request ->
            val offset = request.options.block2?.offset?.toInt() ?: 0
            // BERT blocks up to the last KiB below 16 MiB, then blocks of 16 bytes up to the last number.
            CoapMessage.response(request, CoapCode.CONTENT) {
                val isBert = offset < 16 * MIB - 1024
                payload = ByteArray(if (isBert) minOf(MIB, 16 * MIB - 1024 - offset) else 16)
                options { block2(if (isBert) BlockOption(offset / 1024L, true, 7) else BlockOption(offset / 16L, true, 0)) }
            }
        }
        val client = fixture.bertClient { maxResponseBodySize = 32 * MIB }
        val error = assertFailsWith<CoapException> { client.get(fixture.uri("/x")) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason)
        assertEquals(last / 16L, fixture.sent(byServer = false).last().options.block2?.number, "the last number there is")
    }

    /** RFC 9177 §4.3: Q-Block1 has the same numbers, and a 4.13 may ask for smaller blocks (RFC 7959 §2.9.3). */
    @Test
    fun aQBlockUploadCutTooSmallToNumberFailsWithCoapException() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        backgroundScope.launch {
            val request = peer.receive()
            peer.send(
                peer.response(request, CoapMessageType.NON, "") {
                    code = CoapCode.REQUEST_ENTITY_TOO_LARGE
                    options { qBlock1(BlockOption(0, true, 0)) }
                },
            )
        }
        val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) })
        val error = assertFailsWith<CoapException> { client.put(peer.uri("/x"), ByteArray(16 * MIB + 1)) { nonConfirmable() } }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason)
        assertEquals(0, client.endpoint.exchangeCount())
    }

    @Test
    fun aCancelledProtectionIsNotASecurityFailure() = runTest {
        val fixture = StackFixture(this)
        val security = object : SimpleClientSecurity {
            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): Nothing =
                awaitCancellation()
        }
        val client = fixture.client(CoapClientConfig { this.security = security })
        assertNull(withTimeoutOrNull(1.seconds) { client.get("coap://127.0.0.1:9/x") })
        assertEquals(0, client.endpoint.exchangeCount())
    }

    private companion object {
        const val MIB = 1 shl 20
        const val MESSAGE_SIZE = 4L * MIB
    }
}
