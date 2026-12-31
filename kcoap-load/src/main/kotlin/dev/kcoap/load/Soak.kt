package dev.kcoap.load

import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.common.KcoapException
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import java.net.InetSocketAddress
import java.nio.file.Path
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Clients of every kind against one server in this process, for as long as asked: they come, work ([Work]), and leave,
 * vanish or fall silent. It fails when an answer is wrong, a call does not end, something is logged as an error, or when
 * the heap, the threads or the descriptors that remain after everybody left are more than those of the server alone.
 */
class Soak(options: Options) {
    private val duration = options.double("minutes", 60.0).minutes
    private val clients = options.int("clients", 48)
    private val loss = options.double("loss", 0.05)
    private val duplicates = options.double("duplicates", 0.05)
    private val pause = options.int("pause", 40)
    private val interval = options.int("interval", 30).seconds
    private val latency = options.int("latency", 100).seconds
    private val report = Path.of(options.text("report", "build/soak"))

    init {
        options.requireAllRead()
    }

    private val tally = Tally()
    private val dispatcher = Dispatchers.Default
    private val started = TimeSource.Monotonic.markNow()
    private var histograms = 0

    suspend fun run(): Boolean {
        val serverScope = CoroutineScope(SupervisorJob() + dispatcher)
        val clientScope = CoroutineScope(SupervisorJob() + dispatcher)
        val selector = SelectorManager(Dispatchers.IO)
        val keys = Keys.create()
        // MAX_LATENCY makes most of EXCHANGE_LIFETIME, for which messages are remembered (RFC 7252 §4.8.2).
        val parameters = TransmissionParameters(maxLatency = latency)
        // Shorter than the default ten minutes, so that a run of a few minutes sees silent connections go.
        val reliable = ReliableTransportConfig(acceptedIdleTimeout = 1.minutes, pingTimeout = 10.seconds)
        val server = LoadServer.start(
            serverScope, selector, keys, tally,
            CoapEndpointConfig {
                loggerFactory = tally.loggers("server")
                eventListener = tally.events("server")
                this.reliable = reliable
                this.parameters = parameters
            },
            // Not a day, or those that vanished in this run would still be observers at its end.
            confirmableInterval = 20.seconds,
        )
        val proxy = LossyProxy(InetSocketAddress("127.0.0.1", server.udpPort), loss, duplicates)
        val devices = DeviceFactory(
            clientScope, selector, keys, tally.loggers("client"),
            CoapEndpointConfig {
                loggerFactory = tally.loggers("client")
                eventListener = tally.events { peer ->
                    if ((peer as? Endpoint.Udp)?.port == proxy.port) "lossy client" else "client"
                }
                this.parameters = parameters
            },
            requestTimeout = 60.seconds,
        ) { way ->
            when (way) {
                Way.UDP -> server.udpPort
                Way.LOSSY -> proxy.port
                Way.TCP -> server.tcpPort
                Way.WS -> server.webSocketPort
            }
        }

        // Everything once first, so that classes, thread pools and caches are in the numbers the end is compared with.
        println("Warming up")
        coroutineScope {
            for ((way, protection) in Way.entries.flatMap { way -> Protection.entries.map { way to it } }) {
                val context = contextOf(server, keys, protection, WARM_UP + way.ordinal)
                launch { live(server, devices, way, protection, context, started + 10.seconds) }
            }
        }
        fillContexts(devices)
        val before = settled(server, "before")
        println("Before: $before")

        val end = TimeSource.Monotonic.markNow() + duration
        val workers = List(clients) { number ->
            val way = Way.entries[number % Way.entries.size]
            val protection = Protection.entries[number / Way.entries.size % Protection.entries.size]
            val context = contextOf(server, keys, protection, number)
            clientScope.launch {
                while (end.hasNotPassedNow()) live(server, devices, way, protection, context, end)
            }
        }
        while (end.hasNotPassedNow()) {
            delay(minOf(interval, -end.elapsedNow()).coerceAtLeast(1.seconds))
            observe(server, proxy)
        }
        println("Draining")
        try {
            withTimeout(LIMIT + 1.minutes) { workers.joinAll() }
        } catch (e: TimeoutCancellationException) {
            tally.problem("clients did not end", "${workers.count { it.isActive }} of $clients")
            Vitals.write(report, "threads.txt", Vitals.threadDump())
        }
        val after = settled(server, "after")
        println("After: $after")
        compare(before, after, server)

        proxy.close()
        devices.close()
        server.server.close()
        clientScope.cancel()
        serverScope.cancel()
        selector.close()
        println("Counted\n${tally.describe()}")
        println(if (tally.problemCount == 0L) "PASSED after $duration" else "FAILED\n${tally.describeProblems()}")
        return tally.problemCount == 0L
    }

    /**
     * Runs EDHOC until the server has as many contexts as it ever keeps. The clients get it there too, in some minutes,
     * and more than 1 MB that stays by design would count as growth of the heap.
     */
    private suspend fun fillContexts(devices: DeviceFactory) {
        val device = devices.connect(Way.UDP, Protection.EDHOC)
        repeat(LoadServer.MAX_CONTEXTS) { device.renew(isCombined = false) }
        device.leave()
    }

    /** A pre-shared context for client [number], known to the server too; one for the client's whole life. */
    private suspend fun contextOf(
        server: LoadServer,
        keys: Keys,
        protection: Protection,
        number: Int,
    ): SecurityContext? {
        if (protection != Protection.OSCORE) return null
        val (own, servers) = keys.oscorePair(number)
        server.contexts.add(servers)
        return own
    }

    /** One client's life: it connects, works for a while, with one or several calls at once, and goes in one of three ways. */
    private suspend fun live(
        server: LoadServer,
        devices: DeviceFactory,
        way: Way,
        protection: Protection,
        context: SecurityContext?,
        end: TimeSource.Monotonic.ValueTimeMark,
    ) {
        val work = Work(server, tally, LIMIT)
        val mayFail = way == Way.LOSSY
        val device = try {
            withTimeout(LIMIT) { devices.connect(way, protection, context, combined = Random.nextBoolean()) }
        } catch (e: TimeoutCancellationException) {
            return tally.problem("a call did not end", "connecting over $way with $protection", e)
        } catch (e: KcoapException) {
            tally.count("failed to connect")
            if (!mayFail) tally.problem("failed without loss", "connecting over $way with $protection: ${e.message}", e)
            return
        }
        tally.count("connected ${way.name.lowercase()} ${protection.name.lowercase()}")
        try {
            var isWell = true
            var left = Random.nextInt(5, 80)
            while (isWell && left-- > 0 && end.hasNotPassedNow()) {
                isWell = if (Random.nextInt(10) > 0) {
                    work.next(device, mayFail)
                } else {
                    val results = BooleanArray(4)
                    coroutineScope { repeat(results.size) { launch { results[it] = work.next(device, mayFail) } } }
                    results.all { it }
                }
                delay(Random.nextLong(pause * 2L + 1))
            }
        } finally {
            withContext(NonCancellable) { go(device, way) }
        }
    }

    private suspend fun go(device: Device, way: Way) {
        try {
            when (Random.nextInt(4)) {
                0 -> {
                    tally.count("vanished")
                    // With an observation, which the server finds dead only by what it sends.
                    observeSilently(device)
                    device.vanish()
                }
                1 -> if (way == Way.TCP || way == Way.WS) {
                    tally.count("fell silent")
                    device.fallSilent()
                    delay(Random.nextLong(100_000))
                    device.vanish()
                } else {
                    device.leave()
                }
                else -> device.leave()
            }
        } catch (e: KcoapException) {
            tally.problem("could not leave", "$way: ${e.message}", e)
        }
    }

    private suspend fun observeSilently(device: Device) = try {
        withTimeout(20.seconds) { device.observeAndForget("tick", "${Random.nextInt(4)}") }
    } catch (e: TimeoutCancellationException) {
        tally.count("vanished without its observation")
    } catch (e: CoapException) {
        tally.count("vanished without its observation")
    }

    private fun observe(server: LoadServer, proxy: LossyProxy) {
        val vitals = Vitals.now()
        val seconds = started.elapsedNow().inWholeSeconds
        val line = "%5d s  %s; %s; %s; proxy passed %d lost %d repeated %d; problems %d".format(
            seconds, vitals, server.server.endpoint.stats(), server.server.stats(),
            proxy.passed.sum(), proxy.lost.sum(), proxy.repeated.sum(), tally.problemCount,
        )
        println(line)
        if (histograms++ % HISTOGRAM_EVERY == 0) {
            Vitals.write(report, "histogram-%05d.txt".format(seconds), Vitals.histogram())
        }
    }

    /** What is held once everything that has a lifetime is over: EXCHANGE_LIFETIME is the longest (RFC 7252 §4.8.2). */
    private suspend fun settled(server: LoadServer, name: String): Vitals {
        val lifetime = server.server.endpoint.parameters.exchangeLifetime
        // Only a Confirmable notification finds an observer that vanished, and each one before that may start a transfer.
        withTimeoutOrNull(LIMIT) { while (server.server.stats().observers > 0) delay(1.seconds) }
        println("Waiting $lifetime until nothing is remembered")
        delay(lifetime + 15.seconds)
        Vitals.write(report, "histogram-$name.txt", Vitals.histogram())
        return Vitals.now()
    }

    private fun compare(before: Vitals, after: Vitals, server: LoadServer) {
        val endpoint = server.server.endpoint.stats()
        val resources = server.server.stats()
        val stats = "$endpoint $resources"
        println("The server holds $stats")
        val held = endpoint.exchanges + endpoint.runningHandlers + endpoint.transmissions +
            endpoint.deduplicationEntries + endpoint.reservedMessageIds + endpoint.connections +
            resources.observers + resources.block1Transfers + resources.block2Transfers
        if (held > 0) tally.problem("the server kept something", stats)
        if (after.heap > before.heap + HEAP_SLACK) tally.problem("the heap grew", "from $before to $after")
        if (after.threads > before.threads + THREAD_SLACK) {
            tally.problem("the threads grew", "from $before to $after")
            Vitals.write(report, "threads.txt", Vitals.threadDump())
        }
        if (after.descriptors > before.descriptors + DESCRIPTOR_SLACK) {
            tally.problem("the descriptors grew", "from $before to $after")
        }
    }

    private companion object {
        /** More than any call may take: every block of 100 KB may be lost once, and its repeat takes 2 to 3 seconds. */
        val LIMIT: Duration = 6.minutes
        const val WARM_UP = 1_000_000
        const val HISTOGRAM_EVERY = 10
        const val HEAP_SLACK = 3_000_000L
        const val THREAD_SLACK = 8
        const val DESCRIPTOR_SLACK = 8
    }
}
