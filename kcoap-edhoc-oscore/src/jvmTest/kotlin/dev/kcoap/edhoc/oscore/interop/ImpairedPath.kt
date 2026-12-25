package dev.kcoap.edhoc.oscore.interop

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketAddress
import java.net.SocketException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * A path between clients and the server on 127.0.0.1:[serverPort] that does to each datagram what [fate] says: a UDP
 * relay that clients address as the server, on [port]. Each client gets a port of its own towards the server, so the
 * server tells them apart. Nothing of the host's network changes.
 *
 * [fate] gets the direction (true towards the server) and the number of the datagram in it, from 0, and returns after
 * how many milliseconds each copy goes on: an empty list loses the datagram, and two entries duplicate it.
 */
internal class ImpairedPath(
    private val serverPort: Int,
    private val fate: (toServer: Boolean, number: Int) -> List<Long>,
) : AutoCloseable {
    /** A path that loses, duplicates, delays and reorders at random, see [RandomFate]. */
    constructor(serverPort: Int, seed: Long) : this(serverPort, RandomFate(seed)::of)

    /** How many datagrams the path took, lost and sent twice, and how many arrived after a later one. */
    data class Counts(val taken: Int, val lost: Int, val duplicated: Int, val overtaken: Int)

    private class Direction(val isToServer: Boolean) {
        var taken = 0
        var latest = -1
    }

    private val front = DatagramSocket(0, LOCALHOST)
    private val upstreams = HashMap<SocketAddress, DatagramSocket>()
    private val timer = ScheduledThreadPoolExecutor(1)
    private val toServer = Direction(isToServer = true)
    private val toClient = Direction(isToServer = false)
    private var lost = 0
    private var duplicated = 0
    private var overtaken = 0

    /** Where clients send to. */
    val port: Int = front.localPort

    val counts: Counts @Synchronized get() = Counts(toServer.taken + toClient.taken, lost, duplicated, overtaken)

    init {
        relay(front) { client, datagram ->
            val upstream = upstream(client)
            pass(toServer) { upstream.send(DatagramPacket(datagram, datagram.size, LOCALHOST, serverPort)) }
        }
    }

    @Synchronized
    private fun upstream(client: SocketAddress): DatagramSocket = upstreams.getOrPut(client) {
        DatagramSocket(0, LOCALHOST).also { socket ->
            relay(socket) { _, datagram ->
                pass(toClient) { front.send(DatagramPacket(datagram, datagram.size, client)) }
            }
        }
    }

    private fun relay(from: DatagramSocket, forward: (SocketAddress, ByteArray) -> Unit) {
        thread(isDaemon = true, name = "impaired-path") {
            val buffer = ByteArray(65_535)
            try {
                while (true) {
                    val packet = DatagramPacket(buffer, buffer.size)
                    from.receive(packet)
                    forward(packet.socketAddress, packet.data.copyOf(packet.length))
                }
            } catch (_: SocketException) {
                // closed
            }
        }
    }

    @Synchronized
    private fun pass(direction: Direction, send: () -> Unit) {
        val number = direction.taken++
        val copies = fate(direction.isToServer, number)
        if (copies.isEmpty()) lost++
        if (copies.size > 1) duplicated++
        for (delay in copies) deliver(direction, number, delay, send)
    }

    private fun deliver(direction: Direction, number: Int, delay: Long, send: () -> Unit) {
        if (timer.isShutdown) return
        timer.schedule({
            synchronized(this) { if (number < direction.latest) overtaken++ else direction.latest = number }
            // The other side may be gone, as the server is at the end of a test.
            runCatching(send)
        }, delay, TimeUnit.MILLISECONDS)
    }

    @Synchronized
    override fun close() {
        timer.shutdownNow()
        front.close()
        upstreams.values.forEach { it.close() }
    }

    private companion object {
        val LOCALHOST: InetAddress = InetAddress.getByName("127.0.0.1")
    }
}

/**
 * What happens to the n-th datagram of a direction, drawn from [seed] and n alone, so that a run meets the same faults
 * again as far as the two sides send the same datagrams in the same order. Of [WINDOW] datagrams at most [MOST_LOST]
 * get lost: an exchange that is alone on the path then always gets through within the four retransmissions of RFC 7252
 * §4.8, and no test fails for a run of bad luck.
 */
private class RandomFate(private val seed: Long) {
    private val recent = ArrayDeque<Boolean>()

    fun of(toServer: Boolean, number: Int): List<Long> {
        val random = Random(seed + (if (toServer) 0 else 1_000_003L) + number * 7_919L)
        // All of them drawn each time, so that no draw depends on another's outcome.
        val isUnlucky = random.nextDouble() < LOSS
        val isDuplicated = random.nextDouble() < DUPLICATION
        val isHeldBack = random.nextDouble() < REORDERING
        val delay = random.nextLong(MOST_DELAY) + if (isHeldBack) HOLD else 0
        val delayOfTheCopy = delay + random.nextLong(4 * HOLD)

        val isLost = isUnlucky && recent.count { it } < MOST_LOST
        recent += isLost
        if (recent.size == WINDOW) recent.removeFirst()
        return when {
            isLost -> emptyList()
            isDuplicated -> listOf(delay, delayOfTheCopy)
            else -> listOf(delay)
        }
    }

    private companion object {
        const val LOSS = 0.15
        const val DUPLICATION = 0.15
        const val REORDERING = 0.15

        /** Milliseconds: the delay of each datagram is below MOST_DELAY, and one that is held back waits HOLD more. */
        const val MOST_DELAY = 20L
        const val HOLD = 60L

        const val WINDOW = 10
        const val MOST_LOST = 4
    }
}
