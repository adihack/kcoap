package dev.kcoap.coap.server

import dev.kcoap.coap.stack.ExpiringCache
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.transport.Endpoint
import kotlin.time.Duration

/**
 * The block-wise transfers of one kind that a server keeps for all its clients (RFC 7959 §2.4, §2.5): [capacity] at
 * most, each for [lifetime] after its last use. When it is full, a new transfer takes the place of another, chosen so
 * that one client cannot end the transfers of the rest (RFC 7959 §7.1):
 * - a peer that holds a quarter of the capacity or more and starts another gives up one of its own;
 * - otherwise a peer that holds half of the capacity or more gives up one, whoever starts another;
 * - otherwise it is anyone's.
 *
 * Among those, one that never went past its first block, or whose last block the client asked for, goes before one
 * under way: a flood of first blocks from spoofed addresses, each a peer of its own, ends only such. One that sends
 * second blocks as well gets past that. So a server with message security has caches of their own for what nobody
 * verified: the requests to its public resources, and [OuterBlocks]. Then the one used longest ago goes.
 *
 * A peer that gives up one of its own first loses what it [can do without][isSpare], and that never takes the place of one
 * of its own that it needs: then the new one is not kept. Between peers it does not count, or a flood of transfers that
 * are not spare would end the others.
 *
 * Choosing takes time in proportion to [capacity], and only when full. Not thread safe.
 *
 * @param onDropped told of each transfer that ends before its time, and why: it gave way, expired or lost its peer.
 * @param isSpare whether a peer can do without a transfer: it is over, or can be had again.
 * @param isUnderWay whether a transfer went past its first block and did not reach its last.
 */
internal class TransferCache<V : Any>(
    private val capacity: Int,
    private val lifetime: Duration,
    private val onDropped: (V, String) -> Unit = { _, _ -> },
    private val isSpare: (OperationKey, V) -> Boolean = { _, _ -> false },
    private val isUnderWay: (V) -> Boolean,
) {
    private val entries = ExpiringCache<OperationKey, V>(capacity, lifetime)

    val size: Int get() = entries.size

    /** The keys of all transfers, expired or not, the one used longest ago first. */
    val keys: List<OperationKey> get() = entries.keys

    /** The transfer with [key], whose lifetime starts again, or null. */
    fun get(key: OperationKey, now: Duration): V? {
        dropExpired(now)
        return entries.get(key, now)
    }

    private fun dropExpired(now: Duration) =
        entries.prune(now).forEach { onDropped(it, "The client sent nothing for $lifetime") }

    /**
     * Keeps [value] in place of an earlier one with [key]; returns the peer that lost a transfer to make room, or null.
     * That may be this one.
     */
    fun put(key: OperationKey, value: V, now: Duration): Endpoint? {
        entries.remove(key)?.let { onDropped(it, "The client began again") }
        dropExpired(now)
        val victim = if (entries.size >= capacity) victimFor(key.peer) else null
        if (victim != null) {
            val (place, transfer) = victim
            if (place.peer == key.peer && isSpare(key, value) && !isSpare(place, transfer)) return key.peer
            entries.remove(place)
            onDropped(transfer, "It gave way to another transfer")
        }
        entries.put(key, value, now)
        return victim?.first?.peer
    }

    fun remove(key: OperationKey): V? = entries.remove(key)

    /** Drops every transfer of [peer]. */
    fun forget(peer: Endpoint) {
        entries.removeAll { it.peer == peer }.forEach { onDropped(it, "The client's session or connection ended") }
    }

    /** Drops the expired transfers; returns when the next one expires, or null when none is left. */
    fun prune(now: Duration): Duration? {
        dropExpired(now)
        return entries.earliestExpiry
    }

    private fun victimFor(newcomer: Endpoint): Pair<OperationKey, V> {
        val all = entries.entryList
        val held = all.groupingBy { it.first.peer }.eachCount()
        val payer = if ((held[newcomer] ?: 0) * 4 >= capacity) newcomer else held.keys.find { held.getValue(it) * 2 >= capacity }
        val candidates = if (payer == null) all else all.filter { it.first.peer == payer }
        val idle = candidates.filter { !isUnderWay(it.second) }
        val spare = if (payer == null) null else idle.find { (key, transfer) -> isSpare(key, transfer) }
        return spare ?: idle.firstOrNull() ?: candidates.first()
    }
}
