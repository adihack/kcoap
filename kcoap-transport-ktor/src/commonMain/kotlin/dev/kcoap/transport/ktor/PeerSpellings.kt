package dev.kcoap.transport.ktor

import kotlin.concurrent.Volatile
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * How the application wrote the peers it sent to whose address has more than one spelling. A response matches its
 * request by the peer (RFC 7252 §5.3.2), whose text includes the zone as the application gave it, and the socket
 * reports an address and an interface: `fe80::1%eth0`, `fe80::1%2` and, where the system picks the interface,
 * `fe80::1` may all be that peer. The socket's datagrams are reported under the spelling last sent to.
 */
internal class PeerSpellings {
    private val lock = Mutex()

    /** What was sent to, by the text of the address; copied to be changed. Empty unless zones are in use. */
    @Volatile
    private var hosts: Map<String, String> = emptyMap()

    /** Remembers that the application calls [address] [host]. */
    suspend fun sent(host: String, address: IpAddress) {
        if ('%' !in host && !address.isLinkLocal) return
        val text = address.text
        val isAsReported = host == text && address.scopeId != 0
        if (hosts[text] == host || isAsReported && text !in hosts) return
        lock.withLock {
            // Beyond the limit the oldest goes; one still in use comes back with the next message to it.
            val others = (hosts - text).entries.map { it.toPair() }.takeLast(LIMIT - 1)
            hosts = (others + (text to host)).toMap()
        }
    }

    /** The application's name for [address], or its text. */
    fun hostOf(address: IpAddress): String {
        val text = address.text
        return hosts[text] ?: (if (address.isLinkLocal) hosts[address.literal] else null) ?: text
    }

    private companion object {
        /** Peers with an unusual spelling, of which an application has few. */
        const val LIMIT = 256
    }
}
