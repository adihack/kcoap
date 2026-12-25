package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import java.io.IOException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.yield

/** One side of a connection in memory, for [TlsStream]. What it writes arrives in pieces of [pieces] bytes. */
internal class MemoryPipe(private val inbound: Channel<ByteArray>, private val outbound: Channel<ByteArray>) : ByteStreamConnection {
    var pieces = Int.MAX_VALUE

    /** What changes the bytes on their way out, as an attacker on the path. */
    var tamper: (ByteArray) -> ByteArray = { it }

    /** Whether the other side has stopped reading: writing waits for ever. */
    var isStuck = false
    val written = mutableListOf<ByteArray>()
    private var rest = ByteArray(0)

    override val remote = Endpoint.Tcp("127.0.0.1", 1)
    override val peerIdentity = PeerIdentity.None

    override suspend fun read(into: ByteArray, offset: Int, length: Int): Int {
        if (rest.isEmpty()) rest = inbound.receiveCatching().getOrNull() ?: return -1
        val count = minOf(length, rest.size, pieces)
        rest.copyInto(into, offset, 0, count)
        rest = rest.copyOfRange(count, rest.size)
        return count
    }

    override suspend fun write(bytes: ByteArray) {
        written += bytes
        if (outbound.trySend(tamper(bytes)).isFailure) throw IOException("The pipe is closed")
        if (isStuck) awaitCancellation()
        yield()
    }

    override suspend fun close() {
        outbound.close()
    }
}
