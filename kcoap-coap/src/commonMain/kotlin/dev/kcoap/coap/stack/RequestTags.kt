package dev.kcoap.coap.stack

import dev.kcoap.common.minimalUnsignedBytes
import kotlin.time.Duration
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
 * Going without the option again ("recycling the absent option", §3.4) needs the operation before to have concluded:
 * the server would not take any message of it any more (§3.5.1). That is so once each was answered. Otherwise the key stays
 * [held][release]: a block that arrives late would end up in the body of the next upload, and an answer that the server
 * finishes late would take the place of the next one.
 * - Without message security a message lives for MAX_LATENCY at most and its copies are recognized for
 *   EXCHANGE_LIFETIME (RFC 7252 §4.8.2), so the key is held for that long.
 * - With it, body integrity is worth more than that: somebody on the path may hold a protected block back for as long as
 *   they like, and the server takes it while its Partial IV is in the replay window. A key with such a block is held for
 *   the life of the endpoint. A connection delivers in order, so there it is not (§3.5.1).
 *
 * At most [maxHeld] keys are held. When there are more, the one that would be free first is forgotten, and until
 * then every operation carries a tag, whatever its key.
 *
 * What the endpoint does not know, it cannot hold: an application that starts again with the same address and the same
 * security context begins without tags. Safe to use from any coroutine.
 */
internal class RequestTags(private val maxHeld: Int = MAX_HELD) {
    /** An operation that goes without the option. */
    private class Untagged {
        var hasReplayableBlocks = false
    }

    /** Guards everything below, never held across a suspension; internal for tests. */
    internal val lock = Mutex()
    private val untagged = HashMap<OperationKey, Untagged>()

    /** Until when no operation with the key may go without the option. */
    private val held = LinkedHashMap<OperationKey, Duration>()

    /** Until when no operation at all may, since a held key was forgotten. */
    private var allHeldUntil = Duration.ZERO
    private var last = 0L

    /** The tag of a new operation with [key], or null when it goes without one. Every call needs its [release]. */
    suspend fun acquire(key: OperationKey, now: Duration): ByteArray? = lock.withLock {
        if (key in untagged || now < allHeldUntil || held[key]?.let { now < it } == true) return next()
        held.remove(key)
        untagged[key] = Untagged()
        null
    }

    /** A tag that no other operation has, for one that starts over and must not meet any other. */
    suspend fun fresh(): ByteArray = lock.withLock { next() }

    /**
     * The operation with [key] sends blocks of a body under message security over a link that may deliver them at any
     * time. One with a tag of its own has it in its key, and nothing to note.
     */
    suspend fun sendsReplayableBlocks(key: OperationKey) {
        lock.withLock { untagged[key]?.hasReplayableBlocks = true }
    }

    /**
     * The operation that got [tag] for [key] is over. Unless [isConcluded], the key is held: for [lifetime], or for good
     * when it [sent replayable blocks][sendsReplayableBlocks].
     */
    suspend fun release(key: OperationKey, tag: ByteArray?, isConcluded: Boolean, now: Duration, lifetime: Duration) {
        // The value never comes again.
        if (tag != null) return
        lock.withLock {
            val operation = untagged.remove(key)
            if (operation != null && !isConcluded) {
                hold(key, until = if (operation.hasReplayableBlocks) Duration.INFINITE else now + lifetime, now)
            }
        }
    }

    private fun hold(key: OperationKey, until: Duration, now: Duration) {
        if (held.size >= maxHeld) held.values.removeAll { it <= now }
        if (held.size >= maxHeld) {
            val first = held.entries.minBy { it.value }.key
            allHeldUntil = maxOf(allHeldUntil, held.getValue(first))
            held.remove(first)
        }
        held[key] = until
    }

    private fun next(): ByteArray = minimalUnsignedBytes(++last)

    /** How many operations go without the option, for tests. */
    internal suspend fun untaggedCount(): Int = lock.withLock { untagged.size }

    /** How many keys are held, expired or not, for tests. */
    internal suspend fun heldCount(): Int = lock.withLock { held.size }

    override fun toString(): String = "RequestTags(maxHeld=$maxHeld)"

    companion object {
        /** How many keys are held at most. */
        const val MAX_HELD: Int = 256
    }
}
