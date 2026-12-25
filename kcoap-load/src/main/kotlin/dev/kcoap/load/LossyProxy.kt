package dev.kcoap.load

import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.PriorityQueue
import java.util.SplittableRandom
import java.util.concurrent.atomic.LongAdder
import kotlin.concurrent.thread

/**
 * A UDP proxy in front of [server] that loses, repeats and delays datagrams both ways, each with its own chance, so
 * repeated and late ones also overtake others. Every client gets a socket of its own towards the server, which so sees
 * as many peers as there are; it is closed once neither side sent anything for [IDLE_NANOS].
 */
class LossyProxy(
    private val server: InetSocketAddress,
    private val loss: Double,
    private val duplicates: Double,
    private val delays: Double = 0.02,
    seed: Long = System.nanoTime(),
) : AutoCloseable {
    private val random = SplittableRandom(seed)
    private val selector = Selector.open()
    private val front = DatagramChannel.open().apply {
        configureBlocking(false)
        setOption(java.net.StandardSocketOptions.SO_RCVBUF, 1 shl 20)
        bind(InetSocketAddress("127.0.0.1", 0))
        register(selector, SelectionKey.OP_READ)
    }
    private val flows = HashMap<InetSocketAddress, Flow>()
    private val late = PriorityQueue<Late>(compareBy { it.due })
    private val buffer = ByteBuffer.allocate(65535)

    val port: Int = (front.localAddress as InetSocketAddress).port
    val lost = LongAdder()
    val repeated = LongAdder()
    val passed = LongAdder()

    @Volatile
    private var isRunning = true
    private val worker = thread(name = "lossy-proxy", isDaemon = true) { run() }

    private class Flow(val client: InetSocketAddress, val upstream: DatagramChannel) {
        var lastUsed = System.nanoTime()
    }

    private class Late(val due: Long, val send: () -> Unit)

    private fun run() {
        var nextSweep = System.nanoTime() + SWEEP_NANOS
        while (isRunning) {
            val wait = late.peek()?.let { ((it.due - System.nanoTime()) / 1_000_000).coerceIn(1, 100) } ?: 100
            selector.select(wait)
            val now = System.nanoTime()
            val keys = selector.selectedKeys().iterator()
            while (keys.hasNext()) {
                val key = keys.next()
                keys.remove()
                val flow = key.attachment() as Flow?
                when {
                    flow == null -> receiveFromClients()
                    key.isValid -> receiveFromServer(flow)
                }
            }
            while (true) {
                val due = late.peek()?.takeIf { it.due <= now } ?: break
                late.remove(due)
                due.send()
            }
            if (now > nextSweep) {
                nextSweep = now + SWEEP_NANOS
                flows.values.removeIf { flow ->
                    (now - flow.lastUsed > IDLE_NANOS).also { idle -> if (idle) flow.upstream.close() }
                }
            }
        }
        flows.values.forEach { it.upstream.close() }
        front.close()
        selector.close()
    }

    private fun receiveFromClients() {
        while (true) {
            buffer.clear()
            val client = front.receive(buffer) as InetSocketAddress? ?: return
            buffer.flip()
            val flow = flows.getOrPut(client) {
                val upstream = DatagramChannel.open().apply { configureBlocking(false) }.connect(server)
                Flow(client, upstream).also { upstream.register(selector, SelectionKey.OP_READ, it) }
            }
            flow.lastUsed = System.nanoTime()
            pass(flow) { quietly { flow.upstream.write(it) } }
        }
    }

    private fun receiveFromServer(flow: Flow) {
        while (true) {
            buffer.clear()
            val read = quietly { flow.upstream.read(buffer) } ?: return
            if (read <= 0) return
            buffer.flip()
            flow.lastUsed = System.nanoTime()
            pass(flow) { quietly { front.send(it, flow.client) } }
        }
    }

    private fun pass(flow: Flow, send: (ByteBuffer) -> Unit) {
        if (random.nextDouble() < loss) return lost.increment()
        val isRepeated = random.nextDouble() < duplicates
        val isLate = random.nextDouble() < delays
        if (isRepeated || isLate) {
            val copy = ByteArray(buffer.remaining()).also { buffer.duplicate().get(it) }
            val due = System.nanoTime() + random.nextLong(MAX_DELAY_NANOS)
            late += Late(due) { if (flow.upstream.isOpen) send(ByteBuffer.wrap(copy)) }
        }
        if (isRepeated) repeated.increment()
        passed.increment()
        if (isRepeated || !isLate) send(buffer)
    }

    /** A client that has gone answers with ICMP errors, which a connected socket reports at its next call. */
    private fun <T> quietly(call: () -> T): T? = try {
        call()
    } catch (e: java.io.IOException) {
        null
    }

    override fun close() {
        isRunning = false
        selector.wakeup()
        worker.join()
    }

    private companion object {
        const val SWEEP_NANOS = 5_000_000_000

        /**
         * Longer than a client is silent while a call of its goes on, 48 s at most: after the last retransmission it waits
         * for ACK_TIMEOUT × 2^MAX_RETRANSMIT × ACK_RANDOM_FACTOR (RFC 7252 §4.8), and with NSTART 1 its other calls wait
         * too. From a new socket the server would take the next block of an upload for one of another client.
         */
        const val IDLE_NANOS = 60_000_000_000
        const val MAX_DELAY_NANOS = 80_000_000L
    }
}
