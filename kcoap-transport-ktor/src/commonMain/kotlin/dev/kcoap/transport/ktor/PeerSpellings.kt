package dev.kcoap.transport.ktor

import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update

/**
 * How the application wrote the peers it sent to whose address has more than one spelling. A response matches its
 * request by the peer (RFC 7252 §5.3.2), whose text includes the zone as the application gave it, and the socket
 * reports an address and an interface: `fe80::1%eth0`, `fe80::1%2` and, where the system picks the interface,
 * `fe80::1` may all be that peer. The socket's datagrams are reported under the spelling last sent to.
 *
 * Which interface the system picked for `fe80::1` is not known here, so after a send to it that address is reported
 * without a zone whatever link it is on, until the application sends to it with one again.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class PeerSpellings {
    /**
     * What was sent to, by the text of the address, unless that is what the application calls it too. A link-local
     * address has either one entry without a zone or entries with zones. Empty unless zones are in use.
     */
    private val hosts = AtomicReference<Map<String, String>>(emptyMap())

    /**
     * Remembers that the application calls [address] [host] from now on. If nothing reached the peer, call the
     * function this returns: what the peer was called before then counts again, unless it has been renamed since.
     */
    fun sent(host: String, address: IpAddress): () -> Unit {
        val before = hosts.load()
        val isUsual = '%' !in host && !address.isLinkLocal
        if (isUsual && before.isEmpty()) return NOTHING
        val text = address.text
        // The spelling hostOf falls back on; that of a link-local address without a zone has to be recorded to win.
        val spelling = host.takeUnless { isUsual || it == text && address.scopeId != 0 }
        if (before.isSpelled(spelling, address)) return NOTHING
        // Beyond the limit the oldest goes; one still in use comes back with the next message to it.
        hosts.update { now ->
            val others = now.filterKeys { !replaces(address, it) }
            if (spelling == null) others else others.latest(LIMIT - 1) + (text to spelling)
        }
        return {
            hosts.update { now ->
                if (!now.isSpelled(spelling, address)) return@update now
                (before.filterKeys { replaces(address, it) } + now.filterKeys { !replaces(address, it) }).latest(LIMIT)
            }
        }
    }

    /** The application's name for [address], or its text. */
    fun hostOf(address: IpAddress): String {
        val hosts = hosts.load()
        val text = address.text
        return hosts[text] ?: (if (address.isLinkLocal) hosts[address.literal] else null) ?: text
    }

    /** Whether [address] has the recorded [spelling], or for null none. */
    private fun Map<String, String>.isSpelled(spelling: String?, address: IpAddress): Boolean =
        if (spelling == null) address.text !in this && address.literal !in this else this[address.text] == spelling

    /**
     * Whether a send to [address] ends what is recorded for [text]: its own spelling, the one without a zone, and,
     * if it has no zone itself, those with one.
     */
    private fun replaces(address: IpAddress, text: String): Boolean =
        text == address.text || text == address.literal || address.scopeId == 0 && text.startsWith("${address.literal}%")

    private fun Map<String, String>.latest(count: Int): Map<String, String> =
        if (size <= count) this else entries.drop(size - count).associate { it.toPair() }

    private companion object {
        /** Peers with an unusual spelling, of which an application has few. */
        const val LIMIT = 256

        val NOTHING: () -> Unit = {}
    }
}
