package dev.kcoap.coap.fuzz

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ObserveCancellation
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.TokenGenerator
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.log.RingBufferSink
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope

/**
 * What one fuzz round runs in: virtual time, the [random] of its [seed], and a scope of its own, so that every coroutine
 * the endpoints leave behind can be counted. What breaks an invariant is collected as [violation]s and thrown by
 * [check], with the last things that happened.
 */
class FuzzWorld(private val test: TestScope, val seed: Long) {
    val random = Random(seed)
    private val job = SupervisorJob(test.backgroundScope.coroutineContext[Job])

    /** For the endpoints, the network and the peers of the round; [end] cancels it. */
    val scope = CoroutineScope(
        test.backgroundScope.coroutineContext + job +
            CoroutineExceptionHandler { _, e -> violation("a coroutine failed: ${e.stackTraceToString()}") },
    )

    private val violations = mutableListOf<String>()
    private val history = RingBufferSink(HISTORY)
    private val start = test.testScheduler.timeSource.markNow()
    val now: Duration get() = start.elapsedNow()

    /** The virtual clock. */
    val timeSource: TimeSource get() = test.testScheduler.timeSource

    /** Every event of the endpoints of this round. */
    val events = mutableListOf<EndpointEvent>()

    /**
     * Keeps the last records for a failure, and takes one at ERROR as a violation: docs/logging.md keeps that level for
     * failures of this side, which nothing a peer sends may cause. One round in eight logs at TRACE with payloads, so
     * that no log statement stays untried with hostile values.
     */
    val loggerFactory = LoggerFactory(
        LogConfig.build {
            level = if (seed % 8 == 0L || trace != null) LogLevel.TRACE else LogLevel.DEBUG
            payloadDumps = true
            sink = LogSink { record ->
                history.write(record)
                trace?.invoke("$now ${record.tag}: ${record.message}")
                if (record.level >= LogLevel.ERROR) {
                    violation("logged at ERROR: ${record.message} ${record.error?.stackTraceToString().orEmpty()}")
                }
            }
        },
    )

    fun violation(text: String) {
        trace?.invoke("$now VIOLATION $text")
        if (violations.size < MOST_VIOLATIONS) violations += "at $now: $text"
    }

    /** Runs [check], and takes the [FuzzViolation] it may throw as one about [what]. */
    inline fun checking(what: () -> String, check: () -> Unit) {
        try {
            check()
        } catch (e: FuzzViolation) {
            violation("${what()}: ${e.message}")
        }
    }

    /** @throws FuzzViolation when an invariant was broken. */
    fun check() {
        if (violations.isEmpty()) return
        val records = history.snapshot().joinToString("\n") { "  ${it.tag}: ${it.message}" }
        throw FuzzViolation(violations.joinToString("\n") + "\nThe last records:\n" + records)
    }

    /** A clock, randomness and logging of this round; [change] adds the rest. */
    fun endpointConfig(change: CoapEndpointConfig.Builder.() -> Unit = {}): CoapEndpointConfig = CoapEndpointConfig {
        timeSource = this@FuzzWorld.timeSource
        random = Random(this@FuzzWorld.random.nextLong())
        // By default, tokens are the platform's secure random numbers, and no round would run twice.
        tokenGenerator = TokenGenerator.random(random = Random(this@FuzzWorld.random.nextLong()))
        eventListener = EndpointEventListener { event ->
            events += event
            trace?.invoke("$now $event")
        }
        loggerFactory = this@FuzzWorld.loggerFactory
        change()
    }

    /** A server with bounds so small that a round reaches them, and features the seed chooses. */
    fun serverConfig(
        usesQBlock: Boolean,
        security: ServerMessageSecurity? = null,
        proxy: ForwardProxy? = null,
    ) = CoapServerConfig(
        security = security,
        maxBlockSize = listOf(64, 128, 1024).random(random),
        maxRequestBodySize = 4_096,
        maxConcurrentTransfers = 8,
        confirmableNotificationInterval = CONFIRMABLE_INTERVAL,
        maxObservers = 12,
        maxObserversPerResource = 8,
        maxObserversPerPeer = 5,
        amplification = AmplificationPolicy.entries.random(random),
        maxVerifiedAddresses = 6,
        qBlock = QBlockServerConfig(
            isEnabled = usesQBlock,
            withMessageSecurity = random.nextBoolean(),
            onReliableTransports = random.nextBoolean(),
            maxPartialBodies = 6,
            maxCachedBodies = 6,
            maxBodiesPerPeer = 3,
        ),
        proxy = proxy,
    )

    fun clientConfig(usesQBlock: Boolean, security: ClientMessageSecurity? = null): CoapClientConfig = CoapClientConfig {
        requestTimeout = 100.seconds
        preferredBlockSize = listOf(null, 32, 64, 256).random(random)
        observeCancellation = ObserveCancellation.entries.random(random)
        this.security = security
        // So few entries that they make room for each other.
        if (random.nextBoolean()) responseCache = ResponseCacheConfig(maxEntries = 3)
        if (usesQBlock) {
            qBlock = QBlockClientConfig(
                mode = QBlockMode.entries.random(random),
                withMessageSecurity = random.nextBoolean(),
                missingBlockMBit = random.nextBoolean(),
                onReliableTransports = random.nextBoolean(),
            )
        }
    }

    /** What [server] and its endpoint hold is within the bounds they were given. */
    fun checkBounds(server: CoapServer) {
        val held = server.stats()
        val config = server.config
        fun bound(what: String, count: Int, most: Int) {
            if (count > most) violation("$count $what, more than $most")
        }
        // With message security, clients that nothing verified and protected messages in blocks have places apart. With a
        // proxy so do its clients whose address nobody verified.
        val shares = if (config.security == null) 1 else 2
        val proxied = if (config.proxy == null) 0 else 1
        bound("observers", held.observers, (shares + proxied) * config.maxObservers)
        val mostTransfers = config.maxConcurrentTransfers * ((if (config.security == null) 1 else 3) + proxied)
        bound("Block1 transfers", held.block1Transfers, mostTransfers)
        bound("Block2 transfers", held.block2Transfers, mostTransfers)
        bound("Q-Block1 bodies", held.qBlock1Bodies, shares * config.qBlock.maxPartialBodies)
        bound("Q-Block2 bodies", held.qBlock2Bodies, shares * 2 * config.qBlock.maxCachedBodies)
        checkBounds(server.endpoint)
    }

    fun checkBounds(endpoint: CoapEndpoint) {
        val held = endpoint.stats()
        val config = endpoint.config
        fun bound(what: String, count: Int, most: Int) {
            if (count > most) violation("$count $what at $endpoint, more than $most")
        }
        bound("exchanges", held.exchanges, config.maxExchanges)
        bound("handlers", held.runningHandlers, config.maxConcurrentRequests)
        // A Confirmable notification keeps the Message ID of each older one it took the place of (RFC 7641 §4.5.2).
        bound("transmissions", held.transmissions, config.maxExchanges * (1 + config.parameters.maxRetransmit))
        bound("deduplication entries", held.deduplicationEntries, config.maxDeduplicationEntries)
        bound("reserved Message IDs", held.reservedMessageIds, config.maxReservedMessageIds)
        bound("connections", held.connections, config.reliable.maxConnections)
    }

    /** After EXCHANGE_LIFETIME without a message, [endpoint] holds nothing any more (RFC 7252 §4.8.2). */
    fun checkEmpty(who: String, endpoint: CoapEndpoint) {
        val held = endpoint.stats()
        val isEmpty = held.exchanges == 0 && held.runningHandlers == 0 && held.transmissions == 0 &&
            held.deduplicationEntries == 0 && held.reservedMessageIds == 0 && held.connections == 0
        if (!isEmpty) violation("$who still holds $held")
    }

    /** Checks that every coroutine of the round has ended by itself, now that everything is closed, and ends the round. */
    suspend fun end() {
        delay(1.seconds)
        val left = descendants(job)
        if (left.isNotEmpty()) violation("${left.size} coroutines left after everything was closed: ${left.take(5)}")
        job.cancelAndJoin()
        check()
    }

    private fun descendants(of: Job): List<Job> = of.children.toList().flatMap { listOf(it) + descendants(it) }.filter { it.isActive }

    companion object {
        /** How often a server asks whether an observer is still there (RFC 7641 §4.5). */
        val CONFIRMABLE_INTERVAL: Duration = 10.minutes

        private const val HISTORY = 60
        private const val MOST_VIOLATIONS = 8

        /** Takes every record and event of a round, when it is run alone to see what happens in it. */
        var trace: ((String) -> Unit)? = null
    }
}
