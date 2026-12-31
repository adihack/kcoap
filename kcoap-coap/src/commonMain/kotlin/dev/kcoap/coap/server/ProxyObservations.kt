package dev.kcoap.coap.server

import dev.kcoap.coap.client.ClientObservation
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.Endpoint
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days

/**
 * Which observations a [ForwardProxy] may have with servers, by the limits of its [config]: in all, with one server, and
 * for clients whose address nobody verified.
 *
 * At a limit one goes whose server has said nothing for a day, the longest first: who is left there on either side
 * nobody knows, and without a notification nobody would find out. Without such a one the rules are those of
 * [ProxySlots]: of the client with the most the oldest goes, if that client has more than the newcomer would have, and
 * unverified clients give way to others and take nothing of theirs. An observation that several share counts for the one
 * with the fewest.
 */
internal class ProxyObservations(private val config: ForwardProxyConfig) {
    /**
     * What has to go from [held] for one more of [newcomer] with [server], and why; empty while there is room, and null
     * when there is none to be had. [held] are in the order they began.
     */
    fun makeRoom(
        held: Collection<ClientObservation>,
        server: Endpoint,
        newcomer: ProxyClient,
        now: Duration,
    ): List<Pair<ClientObservation, CoapException>>? {
        val going = ArrayList<Pair<ClientObservation, CoapException>>()
        fun hasRoom(limit: Int, isCounted: (ClientObservation) -> Boolean): Boolean {
            val crowd = held.filter { one -> isCounted(one) && going.none { it.first === one } }
            if (crowd.size < limit) return true
            return going.addIfFound(gives(crowd, newcomer, now))
        }
        val isPossible = (!newcomer.isUnverified || hasRoom(config.maxUnverifiedObservations) { it.isUnverified }) &&
            hasRoom(config.maxObservationsPerOrigin) { it.peer == server } &&
            hasRoom(config.maxObservations) { true }
        return going.takeIf { isPossible }
    }

    private fun <T : Any> MutableList<T>.addIfFound(found: T?): Boolean = found != null && add(found)

    private fun gives(
        crowd: List<ClientObservation>,
        newcomer: ProxyClient,
        now: Duration,
    ): Pair<ClientObservation, CoapException>? {
        val unverified = crowd.filter { it.isUnverified }
        val candidates = if (newcomer.isUnverified) unverified else crowd
        val silent = candidates.mapNotNull { one -> one.latest?.let { one to it.at } }
            .filter { now - it.second >= SILENCE }
        silent.minByOrNull { it.second }?.let { (longest, _) ->
            return longest to CoapException("Silent for too long", CoapException.Reason.RESPONSE_TIMEOUT)
        }
        if (!newcomer.isUnverified) unverified.firstOrNull()?.let { return it to GAVE_WAY }
        val counts = candidates.flatMap { it.holders.distinct() }.groupingBy { it }.eachCount()
        val shares = candidates.map { one -> one to (one.holders.minOfOrNull { counts.getValue(it) } ?: 0) }
        val (largest, share) = shares.maxByOrNull { it.second } ?: return null
        return if (share > (counts[newcomer] ?: 0) + 1) largest to GAVE_WAY else null
    }

    private val ClientObservation.isUnverified: Boolean
        get() = holders.isNotEmpty() && holders.all { (it as? ProxyClient)?.isUnverified == true }

    companion object {
        /** What ends an observation in favour of another client's. */
        val GAVE_WAY = CoapException("It gave its place to another client", CoapException.Reason.IDENTIFIERS_EXHAUSTED)

        /** How long an observation without a word may keep its place when another one needs it. */
        private val SILENCE = 1.days
    }
}
