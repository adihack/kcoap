package dev.kcoap.load

import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.common.KcoapException
import io.ktor.network.selector.SelectorManager
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random
import kotlin.time.ComparableTimeMark
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

/**
 * Thousands of devices, each a client with a socket of its own, against a server in another process that has the
 * protocol's own lifetimes: each asks every [interval] and may observe a state that changes every ten seconds. It shows
 * what a server needs for so many: heap, descriptors, and which of the bounds of `CoapEndpointConfig` they reach.
 */
class Devices(options: Options) {
    private val peers = options.int("peers", 10_000)
    private val way = Way.valueOf(options.text("way", "udp").uppercase())
    private val protection = Protection.valueOf(options.text("protection", "oscore").uppercase())
    private val observe = options.text("observe", "true").toBooleanStrict()
    private val interval = options.double("interval", 30.0).seconds
    private val duration = options.double("minutes", 6.0).minutes
    private val rampUp = options.double("ramp", 30.0).seconds
    private val heap = options.text("heap", "512m")

    /** Passed on to the server. */
    private val bounds = SERVER_OPTIONS
        .mapNotNull { name -> options.text(name, "").takeIf { it.isNotEmpty() }?.let { "--$name=$it" } }

    init {
        options.requireAllRead()
    }

    private val tally = Tally()
    private val times = ConcurrentLinkedQueue<Long>()
    private val answered = AtomicLong()
    private val failed = AtomicLong()
    private val notifications = AtomicLong()

    suspend fun run(): Boolean {
        val seeds = if (protection == Protection.OSCORE) listOf("--clients=$peers") else emptyList()
        RemoteServer(heap, bounds + seeds).use { server ->
            println("The server alone: ${describe(server)}")
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val selector = SelectorManager(Dispatchers.IO)
            val sockets = ManySockets()
            val factory = DeviceFactory(
                scope, selector, Keys.create(), tally.loggers("client"),
                CoapEndpointConfig {
                    loggerFactory = tally.loggers("client")
                    eventListener = tally.events("client")
                    // A device that is quiet for longer than its interval keeps its connection all the same.
                    reliable = ReliableTransportConfig(idleTimeout = interval * 3)
                },
                requestTimeout = 60.seconds, sockets = sockets,
            ) { way -> server.ports[maxOf(0, way.ordinal - 1)] }
            val start = TimeSource.Monotonic.markNow()
            val end = start + rampUp + duration
            // As many as a listening socket queues: more at once are turned away, and would have to try again.
            val connecting = Semaphore(64)
            repeat(peers) { number ->
                scope.launch {
                    delay(rampUp * (number.toDouble() / peers))
                    live(number, factory, connecting, end)
                }
            }
            var before = server.usage()
            var answeredBefore = 0L
            // Fewer requests than these may leave out one interval by chance.
            val isSteady = peers * (REPORT / interval) >= 100
            while (end.hasNotPassedNow()) {
                delay(REPORT)
                val usage = server.usage()
                println("%5d s  %s".format(start.elapsedNow().inWholeSeconds, describe(server)))
                val cpu = (usage - before).cpuNanos / 1e7 / REPORT.inWholeSeconds
                println("         ${clients()}; server CPU ${"%.0f".format(cpu)} %")
                before = usage
                // The devices themselves notice only when their requests time out, which may be after the end.
                val answeredNow = answered.get()
                if (isSteady && answeredNow == answeredBefore) {
                    tally.problem("nobody was answered", "for ${REPORT.inWholeSeconds} s, after $answeredNow answers")
                }
                answeredBefore = answeredNow
            }
            println("The server's counts: ${server.ask("counts")}")
            println("The server's heap: ${server.ask("histogram").replace("|", "\n")}")
            println("The clients' counts:\n${tally.describe()}")
            scope.cancel()
            factory.close()
            sockets.close()
            selector.close()
        }
        println(if (tally.problemCount == 0L) "PASSED" else "FAILED\n${tally.describeProblems()}")
        return tally.problemCount == 0L
    }

    private suspend fun live(number: Int, factory: DeviceFactory, connecting: Semaphore, end: ComparableTimeMark) {
        val context = if (protection == Protection.OSCORE) factory.keys.oscorePair(number).first else null
        val device = try {
            connecting.withPermit { factory.connect(way, protection, context).also { ask(it) } }
        } catch (e: KcoapException) {
            return tally.problem("a device could not connect", "$number: ${e.message}")
        }
        coroutineScope {
            val watching = if (observe) launch { watch(device) } else null
            // Not all at the same moment, as devices that are switched on together would be.
            delay(interval * Random.nextDouble())
            while (end.hasNotPassedNow()) {
                ask(device)
                delay(interval)
            }
            watching?.cancel()
        }
    }

    private suspend fun ask(device: Device) {
        val seed = seeds.incrementAndGet()
        val began = System.nanoTime()
        try {
            val response = device.client.get(device.uri("data", query = listOf("s=$seed", "n=32")))
            val problem = Bodies.problem(response.payload, seed, 32)
            if (response.isSuccess && problem != null) return tally.problem("wrong answer", problem)
            if (!response.isSuccess) {
                failed.incrementAndGet()
                return tally.count("answered ${response.code}")
            }
            times += System.nanoTime() - began
            answered.incrementAndGet()
        } catch (e: KcoapException) {
            failed.incrementAndGet()
            tally.count("failed: ${e.message?.replace(Regex("port=\\d+"), "port")?.take(90)}")
        }
    }

    private suspend fun watch(device: Device) {
        try {
            device.client.observe(device.uri("tick", "3")).collect { response ->
                if (response.isSuccess) {
                    notifications.incrementAndGet()
                } else {
                    tally.count("observation answered ${response.code}")
                }
            }
            tally.count("observation ended")
        } catch (e: KcoapException) {
            tally.count("observation failed: ${e.message?.replace(Regex("port=\\d+"), "port")?.take(90)}")
        }
    }

    private fun describe(server: RemoteServer): String {
        val (heap, threads, descriptors) = server.ask("vitals").split(' ')
        return "heap %.1f MB, %s threads, %s descriptors; %s"
            .format(heap.toLong() / 1e6, threads, descriptors, server.ask("stats"))
    }

    private fun clients(): String {
        val sorted = generateSequence { times.poll() }.toList().sorted()
        fun at(share: Double) = sorted.getOrNull((sorted.size * share).toInt())?.let { it / 1e6 } ?: Double.NaN
        return "answered %d, failed %d, notifications %d, p50 %.1f ms, p99 %.1f ms".format(
            answered.get(), failed.get(), notifications.get(), at(.5), at(.99),
        )
    }

    private companion object {
        val REPORT = 15.seconds
        val SERVER_OPTIONS = listOf(
            "deduplication", "reserved", "requests", "connections", "observers", "contexts", "receive-buffer",
            "handshakes",
        )
        val seeds = AtomicLong(System.nanoTime())
    }
}
