package dev.kcoap.coap.client

import dev.kcoap.coap.stack.BoundEcho
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The Echo values that servers sent before asking for them. RFC 9175 §2.3: "Upon receiving any other response with the
 * Echo option, the client SHOULD echo the Echo option value in the next request to the server", and a server sends such
 * a "preemptive" value when it expects to ask for one soon.
 *
 * The newest of each peer is kept and goes out once, in the next request. That may be one that did not need it; then
 * the server asks as if there had been none. Of more than [MAX_PEERS] peers the oldest values are dropped, which §2.3
 * allows at any time.
 *
 * Safe for concurrent use; nothing here suspends.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class EchoMemory {
    /** The oldest first. */
    private val held = AtomicReference<List<BoundEcho>>(emptyList())

    /** How many values are kept, for tests. */
    val size: Int get() = held.load().size

    /** Keeps [echo], unless nothing would tell that its security context was replaced since. */
    fun keep(echo: BoundEcho) {
        if (echo.scope == null) return
        val kept = BoundEcho(echo.value, echo.link, echo.scope, isOptional = true)
        while (true) {
            val before = held.load()
            val others = before.filter { it.link.peer != kept.link.peer && !it.link.hasEnded }
            if (held.compareAndSet(before, others.takeLast(MAX_PEERS - 1) + kept)) return
        }
    }

    /** The value for the next request to [peer], which is not kept any longer. */
    fun take(peer: Endpoint): BoundEcho? {
        while (true) {
            val before = held.load()
            val found = before.find { it.link.peer == peer } ?: return null
            if (held.compareAndSet(before, before - found)) return found
        }
    }

    companion object {
        const val MAX_PEERS: Int = 64
    }
}
