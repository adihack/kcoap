package dev.kcoap.coap.fuzz

import dev.kcoap.coap.codec.CoapFormatException
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.testkit.InMemoryDatagram
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * The path between a server and its clients ([victims]), with somebody on it who loses, repeats, delays and replays
 * datagrams and sends them on under other addresses, which any network may do, and with [mutates] changes them too.
 * Between everybody else the network only reorders. [isActive] off, it is a good network again.
 */
class HostileNetwork(
    private val world: FuzzWorld,
    val network: InMemoryNetwork,
    private val mutates: Boolean,
    /**
     * How old a datagram may be when it is replayed: less than the time its Message ID is remembered (RFC 7252 §4.5),
     * after which it is a new message, unless message security tells it is not.
     */
    private val oldestReplay: Duration = 100.seconds,
) {
    private class Recorded(val from: Endpoint.Udp, val to: Endpoint, val bytes: ByteArray, val at: Duration)

    private val random = Random(world.random.nextLong())
    private val mutator = MessageMutator(random)
    private val recorded = ArrayDeque<Recorded>()
    private var isOwn = false
    private var datagrams = 0

    val victims = mutableSetOf<Endpoint>()
    var isActive = true

    init {
        network.conditions = LinkConditions(latency = 2.milliseconds, jitter = 10.milliseconds)
        network.filter = ::admits
    }

    private fun admits(datagram: InMemoryDatagram): Boolean {
        if (++datagrams == MOST_DATAGRAMS) world.violation("more than $MOST_DATAGRAMS datagrams in one round")
        if (datagrams >= MOST_DATAGRAMS) return false
        if (isOwn || !isActive || datagram.from !in victims && datagram.to !in victims) return true
        remember(datagram)
        when (random.nextInt(100)) {
            in 0..59 -> return true
            in 60..67 -> return false
            in 68..73 -> {
                forward(datagram.from, datagram.to, datagram.bytes)
                return true
            }
            in 74..79 -> {
                forward(datagram.from, datagram.to, datagram.bytes)
                return false
            }
            in 80..85 -> {
                recorded.filter { world.now - it.at < oldestReplay }.randomOrNull(random)?.let { forward(it.from, it.to, it.bytes) }
                return true
            }
            in 86..89 -> {
                forward(stranger(), datagram.to, if (random.nextBoolean()) datagram.bytes else mutate(datagram.bytes))
                return true
            }
            else -> {
                if (!mutates) return true
                forward(datagram.from, datagram.to, mutate(datagram.bytes))
                return random.nextInt(3) == 0
            }
        }
    }

    private fun remember(datagram: InMemoryDatagram) {
        recorded.addLast(Recorded(datagram.from, datagram.to, datagram.bytes, world.now))
        if (recorded.size > REMEMBERED) recorded.removeFirst()
        decode(datagram.bytes)?.let(mutator::remember)
    }

    private fun mutate(bytes: ByteArray): ByteArray {
        val message = if (random.nextInt(6) == 0) null else decode(bytes)
        return if (message == null) ByteMutator.mutate(bytes, random) else UdpMessageCodec.encode(mutator.mutate(message))
    }

    private fun decode(bytes: ByteArray) = try {
        UdpMessageCodec.decode(bytes)
    } catch (_: CoapFormatException) {
        null
    }

    private fun stranger() = Endpoint.Udp("192.0.2.${random.nextInt(1, 6)}", 5683)

    /** Sends [bytes] on after a moment, mostly a short one. */
    private fun forward(from: Endpoint.Udp, to: Endpoint, bytes: ByteArray) {
        val pause = if (random.nextInt(4) == 0) random.nextInt(0, 8_000).milliseconds else random.nextInt(0, 60).milliseconds
        world.scope.launch {
            delay(pause)
            isOwn = true
            network.spoof(from, to, bytes)
            isOwn = false
        }
    }

    private companion object {
        const val REMEMBERED = 200

        /** No round needs a tenth of it: an exchange that goes on for ever ends here. */
        const val MOST_DATAGRAMS = 100_000
    }
}
