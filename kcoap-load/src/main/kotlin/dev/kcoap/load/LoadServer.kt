package dev.kcoap.load

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.edhoc.oscore.CombinedRequestServer
import dev.kcoap.edhoc.oscore.EdhocResource
import dev.kcoap.edhoc.oscore.EdhocServer
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.network.selector.SelectorManager
import io.ktor.server.cio.CIO
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** A state that changes every [period]: eight bytes that count the changes, then the body of that count. */
class Ticker(
    val index: Int,
    private val size: Int,
    val period: Duration,
    override val notificationType: CoapMessageType,
) :
    ObservableResource("$index") {
    val state = AtomicLong()

    override suspend fun handleGet(context: RequestContext): CoapResponse {
        val count = state.get()
        val body = ByteBuffer.allocate(COUNT_BYTES + size)
            .putLong(count).put(Bodies.of(seedOf(index, count), size)).array()
        return CoapResponse.content(body)
    }

    override suspend fun handlePost(context: RequestContext): CoapResponse {
        change()
        return CoapResponse.changed()
    }

    fun change() {
        state.incrementAndGet()
        notifyObservers()
    }

    companion object {
        const val COUNT_BYTES = 8

        /** The count a representation of the ticker [index] says it has; fails for a body that is not that count's. */
        fun countIn(body: ByteArray, index: Int): Long {
            check(body.size >= COUNT_BYTES) { "a state of ${body.size} bytes" }
            val count = ByteBuffer.wrap(body).getLong()
            Bodies.problem(body.copyOfRange(COUNT_BYTES, body.size), seedOf(index, count), body.size - COUNT_BYTES)
                ?.let { error("the state of count $count $it") }
            return count
        }

        private fun seedOf(index: Int, count: Long) = (index.toLong() shl 48) + count
    }
}

/**
 * The server under load: one endpoint on UDP, TCP and WebSockets, whose resources answer with [Bodies], open to
 * everybody, with OSCORE, or after EDHOC.
 */
class LoadServer private constructor(
    val server: CoapServer,
    val udpPort: Int,
    val tcpPort: Int,
    val webSocketPort: Int,
    val tickers: List<Ticker>,
    val contexts: InMemoryContextRepository,
    val edhoc: EdhocServer,
    val posts: Posts,
) {
    /** How often the handler ran for each POST that a client still waits for. */
    class Posts {
        private val runs = ConcurrentHashMap<Long, AtomicInteger>()

        fun expect(id: Long) {
            runs[id] = AtomicInteger()
        }

        /** Runs for a POST nobody waits for any more are not counted, since the map would keep them. */
        fun ran(id: Long) {
            runs[id]?.incrementAndGet()
        }

        fun runsOf(id: Long): Int = runs.remove(id)?.get() ?: 0
    }

    companion object {
        /** The ticker that changes when a POST asks it to, and not by itself. */
        const val ON_REQUEST = 4

        /** How many contexts from EDHOC the server keeps, unless told otherwise. */
        const val MAX_CONTEXTS = 500

        /**
         * Starts it in [scope], with its sockets on [selector]. [maxContexts] bounds the contexts that EDHOC adds, which
         * stay until they are evicted. An observer that vanished is found by the next Confirmable notification only, which
         * goes out every [confirmableInterval] where the others are Non-confirmable (RFC 7641 §4.5).
         */
        suspend fun start(
            scope: CoroutineScope,
            selector: SelectorManager,
            keys: Keys,
            tally: Tally,
            endpointConfig: CoapEndpointConfig,
            host: String = "127.0.0.1",
            port: Int = 0,
            maxContexts: Int = MAX_CONTEXTS,
            maxObservers: Int = CoapServerConfig.DEFAULT_MAX_OBSERVERS,
            confirmableInterval: Duration = 24.hours,
            receiveBufferSize: Int? = null,
            maxHandshakes: Int = 64,
        ): LoadServer {
            val loggers = endpointConfig.loggerFactory
            val udp = KtorUdpTransport.bind(
                host, port, selector = selector, loggerFactory = loggers, receiveBufferSize = receiveBufferSize,
            )
            val tcp = KtorTcpListener.bind(host, port, selector, loggers)
            val webSocketPort = if (port == 0) 0 else port + 1
            val webSocket = KtorWebSocketListener.start(CIO, host, webSocketPort, loggerFactory = loggers)
            val contexts = InMemoryContextRepository(maxContexts)
            val edhoc = EdhocServer(
                keys.responder, keys.crypto, contexts, maxPendingSessions = maxHandshakes, loggerFactory = loggers,
            )
            val posts = Posts()
            val tickers = listOf(
                Ticker(0, 24, 500.milliseconds, CoapMessageType.CON),
                Ticker(1, 24, 1.seconds, CoapMessageType.NON),
                Ticker(2, 5_000, 2.seconds, CoapMessageType.CON),
                Ticker(3, 24, 10.seconds, CoapMessageType.CON),
                Ticker(ON_REQUEST, 24, Duration.INFINITE, CoapMessageType.CON),
            )
            val config = CoapServerConfig(
                security = CombinedRequestServer(edhoc, OscoreServer(contexts, loggerFactory = loggers)),
                defaultAccess = AccessPolicy.Public,
                maxConcurrentTransfers = 256,
                confirmableNotificationInterval = confirmableInterval,
                maxObservers = maxObservers,
                maxObserversPerResource = maxObservers,
            )
            val endpoint = CoapEndpoint(scope, endpointConfig, transport = udp, listeners = listOf(tcp, webSocket))
            val server = CoapServer(endpoint, config) {
                bodies(tally)
                resource("post") {
                    post {
                        posts.ran(number("id"))
                        CoapResponse.changed()
                    }
                }
                resource(".well-known") { add(EdhocResource(edhoc)) }
                resource("tick") { tickers.forEach { add(it) } }
            }
            tickers.filter { it.period.isFinite() }.forEach { ticker ->
                scope.launch {
                    while (true) {
                        delay(ticker.period)
                        ticker.change()
                    }
                }
            }
            return LoadServer(
                server, udp.localEndpoint.port, tcp.localEndpoint.port,
                java.net.URI(checkNotNull(webSocket.localEndpoint).uri).port,
                tickers, contexts, edhoc, posts,
            )
        }

        /** GET /data?s=<seed>&n=<size> answers with that body; PUT checks that it got it; `ms` makes the handler wait. */
        private fun ResourceBuilder.bodies(tally: Tally) {
            resource("data") {
                get {
                    numberOrNull("ms")?.let { delay(it.milliseconds) }
                    CoapResponse.content(Bodies.of(number("s"), number("n").toInt()))
                }
                put {
                    val problem = Bodies.problem(payload, number("s"), number("n").toInt())
                        ?: return@put CoapResponse.changed()
                    tally.problem("server got a wrong body", "PUT from $peer: $problem")
                    CoapResponse.error(CoapCode.BAD_REQUEST, problem)
                }
            }
        }

        private fun RequestContext.numberOrNull(name: String): Long? =
            query.firstOrNull { it.startsWith("$name=") }?.substringAfter('=')?.toLong()

        private fun RequestContext.number(name: String): Long =
            checkNotNull(numberOrNull(name)) { "No $name in the query" }
    }
}
