package dev.kcoap.coap.server

import dev.kcoap.coap.stack.PlatformCsprng
import dev.kcoap.common.constantTimeEquals
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * The Echo values of a resource that asks for fresh requests ([RequestFreshness]): RFC 9175 Appendix A's list of cached
 * random values with the time each was made, from the platform's CSPRNG.
 *
 * There are at most [MAX_VALUES], shared by all clients, which §2.3 allows: a value is no credential, it proves only that
 * the request was made after it. So nothing is kept per client, and a flood of requests fills nothing and drops no value
 * a client may still return. The newest is handed out again until a quarter of its time is over, so a client always has
 * the other three to return it.
 *
 * A value keeps its own [TimeMark], since the resource it belongs to may move to a server with another clock.
 *
 * Safe for concurrent use; nothing here suspends.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class EchoValues(private val randomBytes: (Int) -> ByteArray = { PlatformCsprng.nextBytes(it) }) {
    private class Value(val bytes: ByteArray, val made: TimeMark)

    /** The oldest first. */
    private val values = AtomicReference<List<Value>>(emptyList())

    /** How many values are kept, for tests. */
    val size: Int get() = values.load().size

    /** Whether [echo] is a value made here less than [within] ago (RFC 9175 §2.3: t1 - t0 < T). */
    fun isFresh(echo: ByteArray?, within: Duration): Boolean {
        if (echo == null) return false
        var isFresh = false
        for (value in values.load()) if (constantTimeEquals(value.bytes, echo) && value.made.elapsedNow() < within) isFresh = true
        return isFresh
    }

    /** The value for a client to return: the newest while it is young enough, or a new one made by the clock [timeSource]. */
    fun current(within: Duration, timeSource: TimeSource): ByteArray {
        while (true) {
            val held = values.load()
            held.lastOrNull()?.takeIf { it.made.elapsedNow() < within / MAX_VALUES }?.let { return it.bytes.copyOf() }
            val value = Value(randomBytes(LENGTH), timeSource.markNow())
            val kept = held.filter { it.made.elapsedNow() < within }.takeLast(MAX_VALUES - 1)
            if (values.compareAndSet(held, kept + value)) return value.bytes.copyOf()
        }
    }

    /** Refuses every value handed out so far (Appendix A: "clearing the cache when an event occurs"). */
    fun expire() {
        values.store(emptyList())
    }

    companion object {
        /** 72 bits, of which [MAX_VALUES] values to hit leave a guess 70: more than the 64 that §5 asks for. */
        const val LENGTH: Int = 9

        const val MAX_VALUES: Int = 4
    }
}
