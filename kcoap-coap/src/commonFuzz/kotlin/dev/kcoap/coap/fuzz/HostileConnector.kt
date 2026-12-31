package dev.kcoap.coap.fuzz

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.codec.CoapFormatException
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.ReliableStreamDecoder
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.testkit.InMemoryConnection
import dev.kcoap.testkit.InMemoryConnectionRefused
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import kotlin.random.Random
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.delay

/**
 * Connections that somebody sits on (RFC 8323): frames are delayed, cut anywhere and joined, signaling messages are put
 * between them, connections are refused and reset, and with [mutates] messages are changed, repeated and left out, in
 * both directions. [isActive] off, they are good connections again.
 */
class HostileConnector(world: FuzzWorld, private val delegate: Connector, private val mutates: Boolean) : Connector {
    private val random = Random(world.random.nextLong())
    private val mutator = MessageMutator(random)

    var isActive = true

    override val schemes: Set<CoapScheme> get() = delegate.schemes

    override suspend fun connect(peer: Endpoint): Connection {
        if (isActive && random.nextInt(12) == 0) throw InMemoryConnectionRefused(peer)
        return when (val connection = delegate.connect(peer)) {
            is ByteStreamConnection -> HostileStream(connection)
            is MessageConnection -> HostileMessages(connection)
        }
    }

    /** One direction of a connection. */
    private inner class Path(private val connection: Connection, private val codec: ReliableMessageCodec) {
        /** The first message has to be the CSM (RFC 8323 §5.3), so nothing goes before it. */
        private var isOpen = false

        /** What arrives in place of [message]. */
        suspend fun pass(message: CoapMessage): List<ByteArray> {
            mutator.remember(message)
            val bytes = codec.encode(message)
            val isFirst = !isOpen
            isOpen = true
            if (!isActive) return listOf(bytes)
            if (random.nextInt(4) == 0) delay(random.nextInt(0, if (random.nextInt(10) == 0) 8_000 else 40).milliseconds)
            val choice = random.nextInt(100)
            return when {
                choice == 0 -> {
                    (connection as? InMemoryConnection)?.reset()
                    emptyList()
                }
                choice < 6 && !isFirst -> listOf(codec.encode(signal()), bytes)
                choice < 26 && mutates -> when (random.nextInt(7)) {
                    0 -> emptyList()
                    1 -> listOf(bytes, bytes)
                    2 -> listOf(ByteMutator.mutate(bytes, random))
                    3 -> listOf(bytes, codec.encode(mutator.mutate(message)))
                    else -> listOf(codec.encode(mutator.mutate(message)))
                }
                else -> listOf(bytes)
            }
        }
    }

    /** A signaling message as a peer may send at any time (RFC 8323 §5.3 to §5.6), or any other. */
    private fun signal(): CoapMessage {
        val empty = CoapMessage.build {
            type = CoapMessageType.CON
            code = CoapCode.PING
            token = random.nextBytes(random.nextInt(0, 5))
        }
        if (random.nextInt(3) == 0) return mutator.signaling(empty)
        return empty.toBuilder().apply { code = HARMLESS.random(random) }.build()
    }

    private inner class HostileStream(private val connection: ByteStreamConnection) : ByteStreamConnection by connection {
        private val outward = Path(connection, ReliableMessageCodec.Tcp)
        private val inward = Path(connection, ReliableMessageCodec.Tcp)
        private val written = ReliableStreamDecoder()
        private val received = ReliableStreamDecoder()
        private val chunk = ByteArray(2_048)
        private var arrived = ByteArray(0)

        override suspend fun write(bytes: ByteArray) {
            // One write for all that comes out, cut anywhere: frames are joined and cut.
            var rest = joined(written.feed(bytes).flatMap { outward.pass(it) })
            while (isActive && rest.size > 1 && random.nextInt(3) == 0) {
                val cut = random.nextInt(1, rest.size)
                connection.write(rest.copyOf(cut))
                rest = rest.copyOfRange(cut, rest.size)
                if (random.nextBoolean()) delay(random.nextInt(0, 20).milliseconds)
            }
            if (rest.isNotEmpty()) connection.write(rest)
        }

        override suspend fun read(into: ByteArray, offset: Int, length: Int): Int {
            while (arrived.isEmpty()) {
                val count = connection.read(chunk, 0, chunk.size)
                if (count < 0) return -1
                arrived = joined(received.feed(chunk.copyOf(count)).flatMap { inward.pass(it) })
            }
            var count = minOf(length, arrived.size)
            if (isActive && count > 1 && random.nextInt(3) == 0) count = random.nextInt(1, count)
            arrived.copyInto(into, offset, 0, count)
            arrived = arrived.copyOfRange(count, arrived.size)
            return count
        }

        private fun joined(parts: List<ByteArray>): ByteArray = parts.fold(ByteArray(0)) { all, part -> all + part }
    }

    private inner class HostileMessages(private val connection: MessageConnection) : MessageConnection by connection {
        private val outward = Path(connection, ReliableMessageCodec.WebSocket)
        private val inward = Path(connection, ReliableMessageCodec.WebSocket)
        private val arrived = ArrayDeque<ByteArray>()

        override suspend fun send(message: ByteArray) {
            for (bytes in through(outward, message)) connection.send(bytes)
        }

        override suspend fun receive(): ByteArray? {
            while (arrived.isEmpty()) arrived += through(inward, connection.receive() ?: return null)
            return arrived.removeFirst()
        }

        private suspend fun through(path: Path, bytes: ByteArray): List<ByteArray> {
            val message = try {
                ReliableMessageCodec.WebSocket.decode(bytes)
            } catch (_: CoapFormatException) {
                return listOf(bytes)
            }
            return path.pass(message)
        }
    }

    private companion object {
        val HARMLESS = listOf(CoapCode.PING, CoapCode.PONG, CoapCode.CSM, CoapCode.PING, CoapCode.PONG, CoapCode.RELEASE)
    }
}
