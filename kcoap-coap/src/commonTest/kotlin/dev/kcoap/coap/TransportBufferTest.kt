package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** What the buffers below a connection do to it: small ones that fill up both ways, and large ones that drain slowly. */
class TransportBufferTest {
    private fun ReliableFixture.closeReasons(): List<String> = events.filterIsInstance<EndpointEvent.ConnectionClosed>().map { it.detail }

    // ---------------------------------------------------------------- small buffers

    /** A side that takes a write while its peer has less than 16 KiB to read; [there] and [here] count that. */
    private class Bounded(
        private val inner: InMemoryByteStream,
        private val there: MutableStateFlow<Int>,
        private val here: MutableStateFlow<Int>,
    ) : ByteStreamConnection by inner {
        override suspend fun write(bytes: ByteArray) {
            there.first { it < 16 * 1024 }
            there.update { it + bytes.size }
            inner.write(bytes)
        }

        override suspend fun read(into: ByteArray, offset: Int, length: Int): Int =
            inner.read(into, offset, length).also { count -> if (count > 0) here.update { it - count } }
    }

    /**
     * Both ends are client and server (RFC 8323 §3.3) and send more large requests than the other handles at once. The
     * responses wait behind the requests, so both sides refuse, and the refusals must not keep either from reading.
     */
    @Test
    fun twoPeersThatRefuseEachOthersRequestsGoOnReading() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val toServer = MutableStateFlow(0)
        val toClient = MutableStateFlow(0)
        val inner = fixture.listen()
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept()?.let { Bounded(it as InMemoryByteStream, toClient, toServer) }
        }
        val connector = object : Connector by fixture.connections.connector {
            override suspend fun connect(peer: Endpoint): Connection =
                Bounded(fixture.connections.connector.connect(peer) as InMemoryByteStream, toServer, toClient)
        }
        val config = fixture.endpointConfig(ReliableTransportConfig(maxMessageSize = 65_536)).toBuilder()
            .apply { maxConcurrentRequestsPerConnection = 4 }.build()
        val opener = CoapEndpoint(backgroundScope, config, connectors = listOf(connector))
        val acceptor = CoapEndpoint(backgroundScope, config, listeners = listOf(listener))
        for (endpoint in listOf(opener, acceptor)) CoapServer(endpoint) { resource("r") { post { CoapResponse.changed() } } }
        assertTrue(opener.ping(Endpoint.Tcp("127.0.0.1", 5683)))

        val calls = listOf(CoapClient(opener) to 5683, CoapClient(acceptor) to 40_000).flatMap { (client, port) ->
            List(60) { async { client.post("coap+tcp://127.0.0.1:$port/r", ByteArray(60_000)).code } }
        }
        val answers = calls.map { call -> runCatching { call.await() } }
        assertEquals(emptyList(), fixture.closeReasons())
        assertEquals(setOf(CoapCode.CHANGED, CoapCode.SERVICE_UNAVAILABLE), answers.map { it.getOrThrow() }.toSet())
        assertTrue(fixture.now < 30.seconds, "nobody waited for a timeout: ${fixture.now}")
    }

    // ---------------------------------------------------------------- large buffers

    /**
     * The server's side on a transport with the buffers that ktor's sockets have on the JVM: a write returns while less
     * than 1 MiB waits, and up to 1 MiB more is on its way to the link, which carries [bytesPerSecond].
     */
    private class Buffered(private val inner: InMemoryByteStream, scope: CoroutineScope, private val bytesPerSecond: Int) :
        ByteStreamConnection by inner {
        private class Waiting(val pieces: List<ByteArray>, val size: Int)

        private val waiting = MutableStateFlow(Waiting(emptyList(), 0))

        /** The peer lost its network: nothing it is sent arrives any more, and nobody says so. */
        var isPeerGone = false

        init {
            scope.launch {
                while (true) {
                    val next = waiting.first { it.size > 0 }
                    waiting.value = Waiting(emptyList(), 0)
                    for (piece in next.pieces) {
                        delay((piece.size * 1000L / bytesPerSecond).milliseconds)
                        if (isPeerGone) awaitCancellation()
                        if (!inner.isClosed) inner.write(piece)
                    }
                }
            }
        }

        override suspend fun write(bytes: ByteArray) {
            waiting.update { Waiting(it.pieces + bytes, it.size + bytes.size) }
            waiting.first { it.size < 1024 * 1024 }
        }
    }

    private class Sensor : ObservableResource("sensor") {
        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content(ByteArray(40_000))
    }

    /** A client that observes a sensor of 40 KB a second over a link of 25 KB a second, and says nothing itself. */
    private inner class SlowObserver(private val test: TestScope, keepAliveInterval: Duration? = null) {
        val fixture = ReliableFixture(test, chunkSize = Int.MAX_VALUE)
        private val sensor = Sensor()
        lateinit var connection: Buffered
        lateinit var server: CoapEndpoint
        var isChanging = true
        var received = 0
        private val config = fixture.endpointConfig(ReliableTransportConfig(keepAliveInterval = keepAliveInterval))

        // Takes a notification as one message: it would ask for the blocks of one, and so say something.
        private val clientConfig = fixture.endpointConfig(ReliableTransportConfig(maxMessageSize = 65_536))

        suspend fun start() {
            val inner = fixture.listen()
            val listener = object : ConnectionListener by inner {
                override suspend fun accept(): Connection? = inner.accept()
                    ?.let { Buffered(it as InMemoryByteStream, test.backgroundScope, bytesPerSecond = 25_000).also { side -> connection = side } }
            }
            server = CoapEndpoint(test.backgroundScope, config, listeners = listOf(listener))
            CoapServer(server) { add(sensor) }
            val client = fixture.client(endpointConfig = clientConfig)
            test.backgroundScope.launch {
                // Until the test closes the server.
                runCatching { client.observe(fixture.uri("/sensor")).collect { received++ } }
            }
            test.backgroundScope.launch {
                while (true) {
                    delay(1.seconds)
                    if (isChanging) sensor.notifyObservers()
                }
            }
        }
    }

    @Test
    fun aPeerThatTakesDataSteadilyIsNotDroppedForAPongThatIsStillOnItsWay() = runTest {
        for (keepAliveInterval in listOf(null, 30.seconds)) {
            val observer = SlowObserver(this, keepAliveInterval)
            observer.start()
            delay(30.minutes)
            assertEquals(emptyList(), observer.fixture.closeReasons())
            assertTrue(observer.fixture.sent(CoapCode.PING, byServer = true).size >= 2)
            assertTrue(observer.received > 1000, "${observer.received} notifications arrived")
            observer.server.close()
        }
    }

    /** What the transport may still hold gives a Ping some minutes more, not forever. */
    @Test
    fun aPeerThatVanishedBehindAFullBufferIsStillDropped() = runTest {
        val observer = SlowObserver(this)
        observer.start()
        delay(5.minutes)
        observer.isChanging = false
        observer.connection.isPeerGone = true
        // Nothing more is queued, so no write stalls: only the Ping finds out, ten minutes after the client's last word,
        // with half a minute for the Pong and by then nothing more for what was sent before.
        delay(5.minutes + 25.seconds)
        assertEquals(emptyList(), observer.fixture.closeReasons())
        delay(10.seconds)
        assertEquals("aborted: Nothing received within 30s after a keep-alive Ping", observer.fixture.closeReasons().first())
    }
}
