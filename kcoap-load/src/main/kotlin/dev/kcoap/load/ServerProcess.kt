package dev.kcoap.load

import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.TransmissionParameters
import io.ktor.network.selector.SelectorManager
import java.lang.management.ManagementFactory
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

/** What a process used since it started: CPU time and allocated bytes of all its threads, and its collections. */
class Usage(val cpuNanos: Long, val allocatedBytes: Long, val collectionMillis: Long) {
    operator fun minus(other: Usage): Usage =
        Usage(
            cpuNanos - other.cpuNanos,
            allocatedBytes - other.allocatedBytes,
            collectionMillis - other.collectionMillis,
        )

    companion object {
        private val system = ManagementFactory.getOperatingSystemMXBean() as com.sun.management.OperatingSystemMXBean
        private val threads = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean

        /** Of every thread, those that have ended too: since Java 21, and the module is built for 17. */
        private val totalAllocated = com.sun.management.ThreadMXBean::class.java.methods
            .firstOrNull { it.name == "getTotalThreadAllocatedBytes" }

        fun now(): Usage = Usage(
            system.processCpuTime,
            allocated(),
            ManagementFactory.getGarbageCollectorMXBeans().sumOf { it.collectionTime },
        )

        private fun allocated(): Long =
            totalAllocated?.invoke(threads) as Long? ?: threads.getThreadAllocatedBytes(threads.allThreadIds).sum()
    }
}

/**
 * The server in a process of its own, whose CPU time, allocations and heap are then its own too. It prints its ports,
 * and answers each line on its standard input: `usage`, `vitals`, `stats`, `counts`, `histogram`; the end of the
 * input ends it.
 */
class ServerProcess(options: Options) {
    private val host = options.text("host", "127.0.0.1")
    private val port = options.int("port", 0)
    private val latency = options.int("latency", 100).seconds
    private val retransmit = options.int("retransmit", 4)
    private val observers = options.int("observers", 10_000)
    private val connections = options.int("connections", ReliableTransportConfig.DEFAULT_MAX_CONNECTIONS)
    private val contexts = options.int("contexts", 20_000)
    private val deduplication = options.int("deduplication", CoapEndpointConfig.DEFAULT_MAX_DEDUPLICATION_ENTRIES)
    private val reserved = options.int("reserved", CoapEndpointConfig.DEFAULT_MAX_RESERVED_MESSAGE_IDS)
    private val requests = options.int("requests", CoapEndpointConfig.DEFAULT_MAX_CONCURRENT_REQUESTS)
    private val receiveBuffer = options.int("receive-buffer", 0)
    private val handshakes = options.int("handshakes", 64)
    private val keySeed = options.int("clients", 0)

    init {
        options.requireAllRead()
    }

    suspend fun run(): Boolean {
        val tally = Tally()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val keys = Keys.create()
        val server = LoadServer.start(
            scope, SelectorManager(Dispatchers.IO), keys, tally,
            CoapEndpointConfig {
                loggerFactory = tally.loggers("server")
                eventListener = tally.events("server")
                parameters = TransmissionParameters(maxLatency = latency, maxRetransmit = retransmit)
                maxExchanges = maxOf(maxExchanges, observers * 2)
                maxReservedMessageIds = reserved
                maxConcurrentRequests = requests
                maxDeduplicationEntries = deduplication
                maxDeduplicationEntriesPerPeer = maxOf(maxDeduplicationEntriesPerPeer, deduplication / 5)
                reliable = ReliableTransportConfig(maxConnections = connections)
            },
            host, port, contexts, observers,
            receiveBufferSize = receiveBuffer.takeIf { it > 0 },
            maxHandshakes = handshakes,
        )
        repeat(keySeed) { server.contexts.add(keys.oscorePair(it).second) }
        println("ready ${server.udpPort} ${server.tcpPort} ${server.webSocketPort}")
        while (true) {
            when (readlnOrNull() ?: break) {
                "usage" -> Usage.now().let { println("${it.cpuNanos} ${it.allocatedBytes} ${it.collectionMillis}") }
                "vitals" -> Vitals.now().let { println("${it.heap} ${it.threads} ${it.descriptors}") }
                "stats" ->
                    println("${server.server.endpoint.stats()} ${server.server.stats()} problems=${tally.problemCount}")
                "counts" -> {
                    val dropped = Vitals.droppedAt(server.udpPort)
                    println("${tally.describe().replace("\n", ";")}; dropped by the kernel $dropped")
                }
                "histogram" -> println(Vitals.histogram().lines().take(30).joinToString("|"))
                else -> println("?")
            }
        }
        scope.cancel()
        return tally.problemCount == 0L
    }
}

/** A [ServerProcess] that this process started, with the same class path and a heap of [heap]. */
class RemoteServer(heap: String, arguments: List<String>, jvm: List<String> = emptyList()) : AutoCloseable {
    private val process = ProcessBuilder(
        listOf(ProcessHandle.current().info().command().get(), "-Xmx$heap", "-XX:MaxDirectMemorySize=128m") + jvm +
            listOf("-cp", System.getProperty("java.class.path"), "dev.kcoap.load.MainKt", "server") + arguments,
    ).redirectError(ProcessBuilder.Redirect.INHERIT).start()
    private val input = process.inputStream.bufferedReader()
    private val output = process.outputStream.bufferedWriter()

    val ports: List<Int> = generateSequence { input.readLine() }.first { it.startsWith("ready ") }
        .split(' ').drop(1).map { it.toInt() }

    fun ask(question: String): String {
        output.write(question + "\n")
        output.flush()
        // What the server found wrong is printed between the answers.
        while (true) {
            val line = input.readLine() ?: error("The server has ended")
            if (!line.startsWith("PROBLEM")) return line
            println("server: $line")
        }
    }

    fun usage(): Usage {
        val (cpu, allocated, collections) = ask("usage").split(' ').map { it.toLong() }
        return Usage(cpu, allocated, collections)
    }

    override fun close() {
        output.close()
        if (!process.waitFor(20, TimeUnit.SECONDS)) process.destroyForcibly()
    }
}
