package dev.kcoap.transport.ktor

import dev.kcoap.coap.stack.CoapException
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException

/**
 * Looks host names up through the platform's resolver, [query], off the caller's thread. The platform's call blocks
 * until it has an answer, up to half a minute when the DNS server is gone, and cannot be interrupted.
 */
internal class HostLookup(private val query: (String) -> List<IpAddress> = ::lookUpHost) {
    /**
     * The addresses of [host], in the platform's order, or the one address it is the literal of. A caller that is
     * cancelled or out of time leaves at once; the thread stays with the platform's call until that returns.
     *
     * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST], naming [host], when it has no address.
     */
    suspend fun addressesOf(host: String): List<IpAddress> {
        val literal = try {
            IpAddress.parse(host)
        } catch (e: IllegalArgumentException) {
            throw unresolved(host, e.message, e)
        }
        if (literal != null) return listOf(literal)
        if (!isName(host)) throw unresolved(host, "it is neither a host name nor an IP address")
        // A scope of its own: as a child of the caller, the blocked call would keep the caller waiting.
        val lookup = CoroutineScope(LOOKUPS).async { query(host) }
        val addresses = try {
            lookup.await()
        } catch (e: CancellationException) {
            // One that still waits for a thread need not run.
            lookup.cancel()
            throw e
        } catch (e: Exception) {
            throw unresolved(host, e.message, e)
        }
        return addresses.ifEmpty { throw unresolved(host, "it has no address") }
    }

    /**
     * The address of this host to bind a socket to: [host] itself if it is a literal, else the first address of the
     * name, an IPv4 one if there is one, as the JVM orders them, so `localhost` is 127.0.0.1 on every target.
     *
     * @throws CoapException as [addressesOf] does.
     */
    suspend fun bindAddressOf(host: String): IpAddress = addressesOf(host).run { firstOrNull { !it.isIpv6 } ?: first() }

    /**
     * What [open] opens to the first address of [host] that accepts, in the platform's order. An address that does
     * not answer gives way to the next one after [ATTEMPT_TIMEOUT], so a dead one among several does not use up the
     * caller's time; the last one has as long as the caller waits.
     *
     * @throws CoapException as [addressesOf] does.
     * @throws Exception of [open] for the first address, when none accepts; those of the others are suppressed in it.
     */
    suspend fun <T : Any> connect(host: String, open: suspend (IpAddress) -> T): T {
        val addresses = addressesOf(host)
        var failure: Exception? = null
        for ((index, address) in addresses.withIndex()) {
            // Not the result of withTimeoutOrNull, which drops one that opens just as the time is up or the caller is
            // cancelled; nobody would close it. A cancelled caller gets it, and learns of its end when it next waits.
            var opened: T? = null
            try {
                if (index == addresses.lastIndex) return open(address)
                withTimeoutOrNull(ATTEMPT_TIMEOUT) { opened = open(address) }
                return opened ?: throw IOException("$address did not answer within $ATTEMPT_TIMEOUT")
            } catch (e: CancellationException) {
                return opened ?: throw e
            } catch (e: Exception) {
                failure?.addSuppressed(e) ?: run { failure = e }
            }
        }
        throw failure!!
    }

    private fun unresolved(host: String, why: String?, cause: Exception? = null) =
        CoapException("Cannot resolve '$host': $why", CoapException.Reason.UNRESOLVED_HOST, cause)

    private companion object {
        /** Two retransmissions of a SYN that got lost (RFC 6298 §2, §5.5: after 1 and 3 seconds). */
        val ATTEMPT_TIMEOUT = 5.seconds

        /** Threads of its own, beside those of `Dispatchers.IO` that ktor's sockets run on, and not too many. */
        val LOOKUPS = Dispatchers.IO.limitedParallelism(16, "kcoap-dns")

        /**
         * Whether [host] may go to the platform's resolver. Those read `010.0.0.1`, `127.1` or `0x7f.1` as the
         * address inet_aton makes of it, another one than its reader sees (RFC 3986 §7.4); no name ends in a
         * number, since top-level domains are alphabetic (RFC 1123 §2.1). C reads a name only up to a NUL.
         */
        fun isName(host: String): Boolean {
            val last = host.removeSuffix(".").substringAfterLast('.')
            val isNumber = last.all { it in '0'..'9' } ||
                last.startsWith("0x", ignoreCase = true) && last.drop(2).all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' }
            return !isNumber && ':' !in host && host.none { it <= ' ' }
        }
    }
}

/**
 * The platform's blocking lookup of a host name: DNS, the hosts file and whatever else it is configured to ask.
 *
 * @throws Exception of the platform's kind when the name has no address or the lookup fails.
 */
internal expect fun lookUpHost(name: String): List<IpAddress>
