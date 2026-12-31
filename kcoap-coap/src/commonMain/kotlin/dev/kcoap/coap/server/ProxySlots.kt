package dev.kcoap.coap.server

import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlinx.coroutines.Job
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The places for the requests a [ForwardProxy] is forwarding, by the limits of its [config] in total, per client and
 * per server.
 *
 * One client must not keep out the others by taking every place, so at a limit that clients share the oldest request
 * of the client with the most places gives way, if that client has more of them than the newcomer would have. Those
 * whose address nobody verified give way to every other client first, and never take the place of one, since one party
 * can send with many addresses.
 *
 * There are only as many places as requests may be under way, so looking through all of them is quick. One [Mutex],
 * never held across a suspension; what has to make room is cancelled after it.
 */
internal class ProxySlots(private val config: ForwardProxyConfig) {
    /** Why a request is not forwarded any longer. */
    enum class End { GAVE_WAY, CLIENT_IS_GONE }

    /** A request of [peer], forwarded in [work], which is cancelled when it [ends][end] before its answer came. */
    class Slot(val peer: Endpoint, val isUnverified: Boolean, private val work: Job) {
        /**
         * Who the request counts for. Behind one address a client may use any number of ports. A request that may
         * have a forged address does not count for the client that really has it.
         */
        val client: Any = Pair((peer as? Endpoint.Udp)?.host ?: peer, isUnverified)

        /** The server it goes to, once that is known; under the lock. */
        var origin: Endpoint? = null

        /** Null for as long as nothing ended it. */
        @Volatile
        var end: End? = null
            private set

        fun cancel(why: End) {
            end = why
            work.cancel()
        }
    }

    private val lock = Mutex()

    /** The oldest first. */
    private val slots = ArrayList<Slot>()

    /** Written under [lock], read without it. */
    @Volatile
    var size = 0
        private set

    /** Takes a place for [slot] unless a limit is reached, which is returned. */
    suspend fun take(slot: Slot): Limit? {
        val evicted = ArrayList<Slot>()
        val refusal = lock.withLock {
            if (slots.count { it.client == slot.client } >= config.maxExchangesPerClient) {
                return@withLock Limit.PROXIED_EXCHANGES_PER_CLIENT
            }
            if (slot.isUnverified) {
                val unverified = slots.filter { it.isUnverified }
                if (unverified.size >= config.maxUnverifiedExchanges) {
                    evicted += gives(unverified, slot) ?: return@withLock Limit.PROXIED_EXCHANGES
                }
            }
            if (slots.size - evicted.size >= config.maxExchanges) {
                evicted += gives(slots, slot) ?: return@withLock Limit.PROXIED_EXCHANGES
            }
            slots.removeAll(evicted)
            slots += slot
            size = slots.size
            null
        }
        if (refusal == null) evicted.forEach { it.cancel(End.GAVE_WAY) }
        return refusal
    }

    /** Has [slot] count for [origin] too, unless that is at its limit. */
    suspend fun assign(slot: Slot, origin: Endpoint): Limit? {
        var evicted: Slot? = null
        val refusal = lock.withLock {
            val others = slots.filter { it.origin == origin }
            if (others.size >= config.maxExchangesPerOrigin) {
                evicted = gives(others, slot) ?: return@withLock Limit.PROXIED_EXCHANGES_PER_ORIGIN
                slots.remove(evicted)
                size = slots.size
            }
            slot.origin = origin
            null
        }
        evicted?.cancel(End.GAVE_WAY)
        return refusal
    }

    /** Which of [taken] makes room for [newcomer]; null when nobody has more than their share. */
    private fun gives(taken: List<Slot>, newcomer: Slot): Slot? {
        val unverified = taken.filter { it.isUnverified }
        if (!newcomer.isUnverified) unverified.firstOrNull()?.let { return it }
        // A forged address costs nothing and has no places yet, so among all clients it would always be next.
        val byClient = (if (newcomer.isUnverified) unverified else taken).groupBy { it.client }
        val most = byClient.values.maxByOrNull { it.size } ?: return null
        val own = byClient[newcomer.client]?.size ?: 0
        return if (most.size > own + 1) most.first() else null
    }

    suspend fun free(slot: Slot) {
        lock.withLock {
            slots.remove(slot)
            size = slots.size
        }
    }

    /** Ends every request of [peer], whose session or connection is over, so nobody waits for the answers. */
    suspend fun forget(peer: Endpoint) {
        lock.withLock { slots.filter { it.peer == peer } }.forEach { it.cancel(End.CLIENT_IS_GONE) }
    }
}
