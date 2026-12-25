package dev.kcoap.coap.stack

import dev.kcoap.common.minimalUnsignedBytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The Request-Tags (RFC 9175 §3) of one [CoapEndpoint]'s operations, shared by all its clients: a server knows a client
 * by its endpoint and security context, not by the object that sent the request.
 *
 * A server that keeps a body in blocks finds it by the options of the request (RFC 7959 §2.4). So of two operations
 * with the same [OperationKey] at the same time, one takes the other's place there: the blocks of two uploads mix, and
 * the rest of a response is that of the other one. RFC 9175 §3.5.2 has the client tell them apart. The first one goes
 * without the option, which keeps messages small (§3.4), so a request that runs alone never carries it. Each further
 * one gets a value that this endpoint never uses again: a count, since short values are enough.
 *
 * Safe to use from any coroutine.
 */
internal class RequestTags {
    /** Guards everything below, never held across a suspension; internal for tests. */
    internal val lock = Mutex()

    /** The operations that go without the option. */
    private val untagged = HashSet<OperationKey>()
    private var last = 0L

    /** The tag of a new operation with [key], or null when it goes without one. Every call needs its [release]. */
    suspend fun acquire(key: OperationKey): ByteArray? = lock.withLock { if (untagged.add(key)) null else minimalUnsignedBytes(++last) }

    /** The operation that got [tag] for [key] is over. */
    suspend fun release(key: OperationKey, tag: ByteArray?) {
        // The value never comes again.
        if (tag == null) lock.withLock { untagged.remove(key) }
    }

    /** How many operations go without the option, for tests. */
    internal suspend fun untaggedCount(): Int = lock.withLock { untagged.size }

    override fun toString(): String = "RequestTags"
}
