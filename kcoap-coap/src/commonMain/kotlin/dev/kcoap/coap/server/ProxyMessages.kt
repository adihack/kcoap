package dev.kcoap.coap.server

import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.ExpiringCache
import dev.kcoap.transport.Endpoint
import kotlin.time.Duration
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * How many messages each client of a [ForwardProxy] had the proxy send lately, over [upstream].
 *
 * Each takes one of the Message IDs that the proxy has for the server, at most 65,536 for EXCHANGE_LIFETIME (RFC 7252
 * §4.4, §4.8.2), and of those for all servers. Once they are used up nobody reaches the server. So a client gets a
 * quarter of either, whatever it asks for and however fast it is answered, and then has to wait. What was begun by then
 * may take as much again. A time begins with a client's first message and lasts for EXCHANGE_LIFETIME.
 *
 * With [sharesUnverified] all clients whose address nobody verified are one here: a forged address costs nothing. That is
 * for a proxy that verifies addresses ([ForwardProxyConfig.verifiesClientAddresses]). For one that does not, each of them
 * counts by itself, or the first that asks much would keep out everybody.
 *
 * Bounded by [CAPACITY]. Beyond it the one with the fewest messages is forgotten, and the next one goes on from its
 * number: so no count is ever too low, however many servers a client asks, and too high by a few at most. One [Mutex],
 * never held across a suspension.
 */
internal class ProxyMessages(private val upstream: CoapEndpoint, private val sharesUnverified: Boolean) {
    private class Time(val endsAt: Duration, var messages: Int)

    private data class Key(val client: Any, val server: Endpoint?)

    private val perServer = maxOf(1, upstream.config.maxReservedMessageIdsPerPeer / SHARES)
    private val inAll = maxOf(1, upstream.config.maxReservedMessageIds / SHARES)
    private val lifetime = upstream.parameters.exchangeLifetime
    private val lock = Mutex()
    private val times = ExpiringCache<Key, Time>(CAPACITY, lifetime)

    /** How long [client] has to wait before it may have [server] asked something, or null when it may now. */
    suspend fun waitOf(client: ProxyClient, server: Endpoint): Duration? = lock.withLock {
        val now = upstream.now()
        timesOf(client, server).mapNotNull { (key, limit) ->
            times.peek(key, now)?.takeIf { it.messages >= limit }?.let { it.endsAt - now }
        }.maxOrNull()
    }

    /** Counts a message to [server] for [client]; false when it is one too many also for what was begun already. */
    suspend fun count(client: ProxyClient, server: Endpoint): Boolean = lock.withLock {
        val now = upstream.now()
        timesOf(client, server).map { (key, limit) ->
            val time = times.peek(key, now) ?: begin(key, now)
            ++time.messages <= 2 * limit
        }.all { it }
    }

    private fun begin(key: Key, now: Duration): Time {
        times.prune(now)
        val fewest = if (times.size < CAPACITY) null else times.entryList.minBy { (_, time) -> time.messages }
        fewest?.let { (forgotten, _) -> times.remove(forgotten) }
        return Time(now + lifetime, fewest?.second?.messages ?: 0).also { times.put(key, it, now) }
    }

    /** Whether the messages of [client] count together with those of others. */
    fun isShared(client: ProxyClient): Boolean = sharesUnverified && client.isUnverified

    private fun timesOf(client: ProxyClient, server: Endpoint): List<Pair<Key, Int>> {
        val who: Any = if (isShared(client)) UNVERIFIED else client
        return listOf(Key(who, server) to perServer, Key(who, server = null) to inAll)
    }

    private companion object {
        const val SHARES = 4
        const val CAPACITY = 4096
        const val UNVERIFIED = "unverified"
    }
}
