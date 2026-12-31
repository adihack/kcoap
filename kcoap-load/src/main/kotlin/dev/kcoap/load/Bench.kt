package dev.kcoap.load

import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.common.KcoapException
import dev.kcoap.oscore.SecurityContext
import io.ktor.network.selector.SelectorManager
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlin.time.TimeSource.Monotonic.ValueTimeMark
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch

/**
 * How many requests a second the server answers, how long each takes, and what each costs: CPU time and allocated bytes
 * of the server, which runs in a process of its own, and of the clients in this one. Each client has a socket of its
 * own and one request under way, as NSTART asks (RFC 7252 §4.7). Every case runs [rounds] times, in turn with the others, so
 * that what else the machine does meets all of them; the median counts, and the CPU time and the allocations say more
 * than the wall time.
 */
class Bench(options: Options) {
    private val clientCounts = options.list("clients", "1,16,256").map { it.toInt() }
    private val names = options.list("cases", CASES.joinToString(",") { it.name })
    private val time = options.double("seconds", 5.0).seconds
    private val warmUp = options.double("warmup", 2.0).seconds
    private val rounds = options.int("rounds", 3)
    private val heap = options.text("heap", "512m")
    private val jvm = options.list("jvm", "")

    init {
        options.requireAllRead()
    }

    /** What a client does again and again; null for notifications, which nobody asks for. */
    private class Case(
        val name: String,
        val way: Way,
        val protection: Protection,
        val step: (suspend Bench.(Device) -> Unit)?,
    )

    private class Result(
        val perSecond: Double,
        val p50: Long,
        val p99: Long,
        val serverCpu: Double,
        val serverBytes: Double,
        val clientCpu: Double,
        val clientBytes: Double,
    )

    private val tally = Tally()
    private val seeds = AtomicLong()

    /** The clients' pre-shared contexts, for all rounds: a context must never start again (RFC 8613 §7.2.1). */
    private val contexts = HashMap<Int, SecurityContext>()
    private lateinit var devices: DeviceFactory

    suspend fun run(): Boolean {
        val cases = names.map { name ->
            CASES.firstOrNull { it.name == name } ?: error("No case $name; there are ${CASES.map { it.name }}")
        }
        val results = LinkedHashMap<Pair<Case, Int>, MutableList<Result>>()
        // A client may send 65,536 messages per EXCHANGE_LIFETIME (RFC 7252 §4.4), and the server remembers as long each
        // message that must not be processed twice. So that lifetime is a few seconds here, on both sides, and there is
        // room for what is sent in it: with the defaults, these bounds would be measured and not the code. And 256
        // clients that ask at once are about what the system's receive buffer holds, so it gets a larger one.
        val quick = listOf(
            "--latency=0", "--retransmit=2", "--clients=${clientCounts.max()}",
            "--deduplication=2000000", "--reserved=2000000", "--requests=1024", "--receive-buffer=4000000",
            "--handshakes=1024",
        )
        RemoteServer(heap, quick, jvm).use { server ->
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val selector = SelectorManager(Dispatchers.IO)
            devices = DeviceFactory(
                scope, selector, Keys.create(), tally.loggers("client"),
                CoapEndpointConfig {
                    loggerFactory = tally.loggers("client")
                    eventListener = tally.events("client")
                    parameters = TransmissionParameters(maxLatency = 0.seconds, maxRetransmit = 2)
                    maxReservedMessageIds = 2_000_000
                    maxDeduplicationEntries = 2_000_000
                    maxDeduplicationEntriesPerPeer = 1_000_000
                },
                requestTimeout = 30.seconds,
            ) { way -> server.ports[maxOf(0, way.ordinal - 1)] }
            repeat(rounds) { round ->
                for ((case, clients) in cases.flatMap { case -> clientCounts.map { case to it } }) {
                    val result = measure(case, clients, server)
                    results.getOrPut(case to clients) { mutableListOf() } += result
                    println("round ${round + 1} ${describe(case, clients, listOf(result))}")
                }
            }
            println("server: ${server.ask("stats")}")
            println("server: ${server.ask("counts")}")
            println("clients: ${tally.describe()}")
            devices.close()
            scope.cancel()
            selector.close()
        }
        println(
            "\n%-14s %7s %9s %8s %8s %11s %11s %11s %11s".format(
                "median", "clients", "per s", "p50 ms", "p99 ms", "server us", "server kB", "client us", "client kB",
            ),
        )
        results.forEach { (key, of) -> println(describe(key.first, key.second, of)) }
        if (tally.problemCount > 0) println("FAILED\n${tally.describeProblems()}")
        return tally.problemCount == 0L
    }

    private fun describe(case: Case, clients: Int, of: List<Result>): String {
        fun median(value: (Result) -> Double) = of.map(value).sorted()[of.size / 2]
        return "%-14s %7d %9.0f %8.2f %8.2f %11.1f %11.1f %11.1f %11.1f".format(
            case.name, clients, median { it.perSecond }, median { it.p50 / 1e6 }, median { it.p99 / 1e6 },
            median { it.serverCpu / 1e3 }, median { it.serverBytes / 1e3 },
            median { it.clientCpu / 1e3 }, median { it.clientBytes / 1e3 },
        )
    }

    private suspend fun measure(case: Case, clients: Int, server: RemoteServer): Result {
        val all = List(clients) { number ->
            val isProtected = case.protection == Protection.OSCORE
            val context = if (isProtected) contexts.getOrPut(number) { devices.keys.oscorePair(number).first } else null
            devices.connect(case.way, case.protection, context)
        }
        // A listener turns away what connects while its queue is full (RFC 8323 has no way to ask for patience).
        if (case.step != null && case.way != Way.UDP) {
            all.chunked(64).forEach { some -> coroutineScope { some.forEach { launch { get(it, SMALL) } } } }
        }
        val samples = List(clients) { Samples() }
        val start = TimeSource.Monotonic.markNow() + warmUp
        val end = start + time
        var usage: Pair<Usage, Usage>? = null
        coroutineScope {
            val step = case.step
            val workers = if (step == null) {
                notify(all, start, end, samples)
            } else {
                all.mapIndexed { index, device ->
                    launch(Dispatchers.Default) {
                        while (end.hasNotPassedNow()) {
                            val began = System.nanoTime()
                            try {
                                step(this@Bench, device)
                            } catch (e: KcoapException) {
                                tally.problem("a request failed", "${case.name} with $clients clients: ${e.message}")
                                continue
                            }
                            if (start.hasPassedNow()) samples[index].add(System.nanoTime() - began)
                        }
                    }
                }
            }
            delay(warmUp)
            val before = server.usage() to Usage.now()
            workers.joinAll()
            usage = server.usage() - before.first to Usage.now() - before.second
        }
        all.forEach { it.leave() }
        val times = samples.flatMap { it.toList() }.sorted()
        val count = times.size.coerceAtLeast(1).toDouble()
        val (ofServer, ofClients) = checkNotNull(usage)
        return Result(
            perSecond = count / time.inWholeMilliseconds * 1000,
            p50 = times.getOrElse(times.size / 2) { 0 },
            p99 = times.getOrElse(times.size * 99 / 100) { 0 },
            serverCpu = ofServer.cpuNanos / count,
            serverBytes = ofServer.allocatedBytes / count,
            clientCpu = ofClients.cpuNanos / count,
            clientBytes = ofClients.allocatedBytes / count,
        )
    }

    /**
     * All [devices] observe one resource, which changes once each of them has its last state; a sample is the time of a
     * notification.
     */
    private fun CoroutineScope.notify(
        devices: List<Device>,
        start: ValueTimeMark,
        end: ValueTimeMark,
        samples: List<Samples>,
    ): List<Job> {
        val arrived = Channel<Unit>(Channel.UNLIMITED)
        var changed = 0L
        val observers = devices.mapIndexed { index, device ->
            launch(Dispatchers.Default) {
                device.client.observe(device.uri("tick", "${LoadServer.ON_REQUEST}")).collect { response ->
                    Ticker.countIn(response.payload, LoadServer.ON_REQUEST)
                    if (start.hasPassedNow()) samples[index].add(System.nanoTime() - changed)
                    arrived.send(Unit)
                }
            }
        }
        val source = launch(Dispatchers.Default) {
            repeat(devices.size) { arrived.receive() }
            while (end.hasNotPassedNow()) {
                changed = System.nanoTime()
                devices.first().client.post(devices.first().uri("tick", "${LoadServer.ON_REQUEST}"), ByteArray(0))
                repeat(devices.size) { arrived.receive() }
            }
            observers.forEach { it.cancelAndJoin() }
        }
        return observers + source
    }

    /** The times of one client, without a box for each. */
    private class Samples {
        private var values = LongArray(1024)
        private var size = 0

        fun add(value: Long) {
            if (size == values.size) values = values.copyOf(size * 2)
            values[size++] = value
        }

        fun toList(): List<Long> = values.asList().subList(0, size)
    }

    private suspend fun get(device: Device, size: Int) {
        val seed = seeds.incrementAndGet()
        val response = device.client.get(device.uri("data", query = listOf("s=$seed", "n=$size")))
        Bodies.problem(response.payload, seed, size)?.let { error(it) }
    }

    private suspend fun put(device: Device, size: Int) {
        val seed = seeds.incrementAndGet()
        val uri = device.uri("data", query = listOf("s=$seed", "n=$size"))
        val response = device.client.put(uri, Bodies.of(seed, size))
        check(response.isSuccess) { "$response" }
    }

    private companion object {
        const val SMALL = 32
        const val BODY = 100_000

        val CASES: List<Case> = listOf(
            Case("get-udp", Way.UDP, Protection.NONE) { get(it, SMALL) },
            Case("get-udp-oscore", Way.UDP, Protection.OSCORE) { get(it, SMALL) },
            Case("get-tcp", Way.TCP, Protection.NONE) { get(it, SMALL) },
            Case("get-tcp-oscore", Way.TCP, Protection.OSCORE) { get(it, SMALL) },
            Case("get-ws", Way.WS, Protection.NONE) { get(it, SMALL) },
            Case("down-udp", Way.UDP, Protection.NONE) { get(it, BODY) },
            Case("down-udp-oscore", Way.UDP, Protection.OSCORE) { get(it, BODY) },
            Case("down-tcp", Way.TCP, Protection.NONE) { get(it, BODY) },
            Case("down-ws", Way.WS, Protection.NONE) { get(it, BODY) },
            Case("up-udp", Way.UDP, Protection.NONE) { put(it, BODY) },
            Case("up-udp-oscore", Way.UDP, Protection.OSCORE) { put(it, BODY) },
            Case("up-tcp", Way.TCP, Protection.NONE) { put(it, BODY) },
            // A new client each time: its socket, the handshake with message_3 on its own, and the end of it.
            Case("edhoc-udp", Way.UDP, Protection.NONE) {
                devices.connect(Way.UDP, Protection.EDHOC, combined = false).leave()
            },
            Case("notify-udp", Way.UDP, Protection.NONE, null),
            Case("notify-tcp", Way.TCP, Protection.NONE, null),
        )
    }
}
