package dev.kcoap.coap.stack

import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * An estimate of how long the transport of one connection still needs for what it took, so that a keep-alive Ping behind
 * that is not held against its peer (RFC 8323 §5.4). No transport says what is left in its buffers and the system's: a
 * write to a ktor socket returns on the JVM while up to 2 MiB of earlier ones wait there.
 *
 * Every byte written counts, and they drain at the rate of the slowest peer to be waited for, one that takes
 * [BYTES_PER_STALL_TIMEOUT] within the write-stall timeout. A slower one is dropped by that timeout as well, where a
 * transport shows progress in steps of that size, as ktor's does. For a peer that takes data at least that fast the
 * estimate is never too short, as long as the transport holds no more than [CAPACITY]. For one that takes nothing more
 * it runs out all the same. Used by the connection's writer only.
 */
internal class TransportBacklog(writeStallTimeout: Duration?) {
    /** An infinite timeout asks for no limit, as null does; taken as it is, one byte would excuse a Ping for good. */
    private val timePerStep = writeStallTimeout?.takeIf { it.isFinite() } ?: ReliableTransportConfig.DEFAULT_WRITE_STALL_TIMEOUT

    /** When the slowest peer has taken everything. */
    private var emptyAt = Duration.ZERO

    /** The transport took [bytes] at [now]; [inTransit] is what it may hold where that can be more than [CAPACITY]. */
    fun written(now: Duration, bytes: Int, inTransit: Long = 0) {
        emptyAt = minOf(maxOf(emptyAt, now) + timeFor(bytes.toLong()), now + timeFor(maxOf(CAPACITY, inTransit)))
    }

    /** How long what was written may still take at [now], in whole seconds: less than one is no backlog. */
    fun remaining(now: Duration): Duration = (emptyAt - now).inWholeSeconds.coerceAtLeast(0).seconds

    private fun timeFor(bytes: Long): Duration = timePerStep * (bytes.toDouble() / BYTES_PER_STALL_TIMEOUT)

    companion object {
        /** The step in which ktor's sockets show progress on the JVM: 17 KB/s with the default timeout of a minute. */
        const val BYTES_PER_STALL_TIMEOUT = 1024L * 1024

        /** Twice what ktor's sockets hold on the JVM; the rest is for the buffers of the system. */
        const val CAPACITY = 4 * BYTES_PER_STALL_TIMEOUT
    }
}
