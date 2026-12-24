package dev.kcoap.coap.client

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.transport.Endpoint
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The responses a client keeps, and the rules of RFC 7252 §5.6 for them; [CachingClient] does the asking. There is one
 * response per key, the least recently used go first, and nothing here waits for the network.
 *
 * Every request that may bring a response has a [Fill]. A response counts from just before its request was sent, the
 * earliest moment it may be from, so it is never older than it says (§5.7.1). What makes the stored responses of a resource
 * doubtful, a request of the client's own that may change it or a notification, also spoils the fills under way: nobody can
 * tell whether their responses are from before or after it.
 *
 * @param now the clock that ages the responses.
 */
internal class ResponseStore(private val config: ResponseCacheConfig, private val now: () -> Duration) {
    /**
     * A stored [response], brought or last validated by a request sent at [asOf]. [size] is what it counts for in
     * [ResponseCacheConfig.maxBytes].
     */
    class Entry(val response: CoapResponse, val asOf: Duration, val size: Long) {
        /** Whether something said that this response may no longer be the current one: it must be validated. */
        var isStale: Boolean = false

        /** What a request for validation names, or null: a representation has one ETag at most (RFC 7252 §5.10.6.1). */
        val etag: ByteArray? get() = response.options.etags.singleOrNull()

        /** RFC 7252 §5.6.1: as old as its Max-Age a response is still fresh. */
        fun isFreshAt(time: Duration): Boolean = !isStale && isWithinMaxAge(time)

        fun isWithinMaxAge(time: Duration): Boolean = time - asOf <= response.options.maxAge.seconds
    }

    /** A request under way since [asOf] whose response may be kept under [key]; [validating] is what its ETag names. */
    class Fill(val key: OperationKey, val asOf: Duration, val validating: Entry?) {
        /** Whether the response may be older than something the client knows of by now, so it is not kept. */
        var isSpoiled: Boolean = false
    }

    sealed interface Lookup {
        class Hit(val response: CoapResponse) : Lookup

        class Miss(val fill: Fill) : Lookup
    }

    private val lock = Mutex()

    /** From the entry used longest ago to the latest. */
    private val entries = LinkedHashMap<OperationKey, Entry>()
    private val fills = LinkedHashSet<Fill>()
    private var bytes = 0L

    /**
     * The fresh response for [key], with the Max-Age it has left, if [mayServe]; else a [Fill], which the caller must
     * [end]. When a response is kept but not fresh, and [mayServe], the fill says which ETag to validate it with.
     */
    suspend fun begin(key: OperationKey, mayServe: Boolean): Lookup {
        var time = Duration.ZERO
        var entry: Entry? = null
        val fill = lock.withLock {
            time = now()
            entry = if (mayServe) entries[key] else null
            entry?.takeIf { it.isFreshAt(time) }?.let { fresh ->
                entries.remove(key)
                entries[key] = fresh
                return@withLock null
            }
            Fill(key, time, entry?.takeIf { it.etag != null }).also { fills += it }
        }
        return if (fill != null) Lookup.Miss(fill) else Lookup.Hit(aged(checkNotNull(entry), time))
    }

    /**
     * Takes the [response] to the request of [fill] and returns what the caller gets, or null when the request must be sent
     * again without an ETag: its 2.03 validated nothing the client has (RFC 7252 §5.6.2). Only a trusted response, one whose
     * request went out in the security scope of [fill]'s key, changes what is stored, and only a trusted 2.03 is believed.
     */
    suspend fun complete(fill: Fill, response: CoapResponse, isTrusted: Boolean): CoapResponse? {
        if (response.code != CoapCode.VALID) {
            if (isTrusted) {
                val kept = if (response.code == CoapCode.CONTENT) withoutMomentary(response) else null
                lock.withLock { if (kept != null) keep(fill, kept) else outdate(fill) }
            }
            return response
        }
        val etag = response.options.etags.singleOrNull()
        val base = fill.validating ?: lock.withLock { entries[fill.key] }
        if (isTrusted && base != null && etag != null && base.etag.contentEquals(etag)) {
            val merged = withoutMomentary(validated(base.response, response))
            val time = lock.withLock {
                keep(fill, merged)
                now()
            }
            return if (fill.validating != null) aged(Entry(merged, fill.asOf, 0), time) else response
        }
        if (isTrusted) {
            lock.withLock {
                // The current representation has another ETag than the stored one, or none that could be compared.
                if (fill.validating == null) outdate(fill) else if (entries[fill.key] === fill.validating) remove(fill.key)
            }
        }
        return if (fill.validating == null) response else null
    }

    /** The request of [fill] is over, whatever came of it. */
    suspend fun end(fill: Fill) {
        lock.withLock { fills -= fill }
    }

    /**
     * Something may have changed the resource at [path] of [peer], or of [host], the Uri-Host a name was sent as: a resolver
     * may find another address for it each time. Whatever is stored for it, of any query, method and scope, must be
     * validated from now on, and goes when it has no ETag (RFC 7252 §5.9.1.1).
     */
    suspend fun invalidate(peer: Endpoint, host: String?, path: List<String>) {
        lock.withLock {
            entries.keys.filter { it.names(peer, host, path) }.forEach(::markStale)
            fills.forEach { if (it.key.names(peer, host, path)) it.isSpoiled = true }
        }
    }

    /** Forgets every response, those under way included. */
    suspend fun clear() {
        lock.withLock {
            entries.clear()
            bytes = 0
            fills.forEach { it.isSpoiled = true }
        }
    }

    /** What is stored, for tests. */
    class Sizes(val entries: Int, val bytes: Long, val fills: Int)

    internal suspend fun sizes(): Sizes = lock.withLock { Sizes(entries.size, bytes, fills.size) }

    // ---------------------------------------------------------------- under the lock

    private fun keep(fill: Fill, response: CoapResponse) {
        val present = entries[fill.key]
        if (fill.isSpoiled || present != null && present.asOf > fill.asOf) return
        remove(fill.key)
        val entry = Entry(response, fill.asOf, sizeOf(fill.key, response))
        // RFC 7252 §5.10.5: with Max-Age 0 the server says not to keep it.
        val isUseful = response.options.maxAge > 0 && (entry.etag != null || entry.isWithinMaxAge(now()))
        if (!isUseful || entry.size > config.maxBytes) return
        entries[fill.key] = entry
        bytes += entry.size
        while (entries.size > config.maxEntries || bytes > config.maxBytes) remove(entries.keys.first())
    }

    /** The server answered [fill]'s request with something else than what is stored, which then is not current. */
    private fun outdate(fill: Fill) {
        val present = entries[fill.key] ?: return
        if (present.asOf <= fill.asOf) markStale(fill.key)
    }

    private fun markStale(key: OperationKey) {
        val entry = entries[key] ?: return
        if (entry.etag == null) remove(key) else entry.isStale = true
    }

    private fun remove(key: OperationKey) {
        entries.remove(key)?.let { bytes -= it.size }
    }

    private companion object {
        /** What an option costs next to its value, and an entry next to its key and response, about. */
        const val OPTION_OVERHEAD = 16L
        const val ENTRY_OVERHEAD = 256L

        /** RFC 7252 §5.4.2: the bit of an option number that says the option is unsafe to forward. */
        const val UNSAFE = 0x02

        fun sizeOf(key: OperationKey, response: CoapResponse): Long =
            ENTRY_OVERHEAD + key.bodySize + response.payloadSize + sizeOf(key.options) + sizeOf(response.options)

        fun sizeOf(options: Iterable<CoapOption>): Long = options.sumOf { it.length + OPTION_OVERHEAD }

        fun OperationKey.names(peer: Endpoint, host: String?, path: List<String>): Boolean =
            (this.peer == peer || host != null && host == valuesOf(CoapOptions.URI_HOST.number).firstOrNull()) &&
                valuesOf(CoapOptions.URI_PATH.number) == path

        private fun OperationKey.valuesOf(number: Int): List<String> = options.filter { it.number == number }.map { it.stringValue() }

        /** [entry]'s response at [time], with the whole seconds of its Max-Age that are left. */
        fun aged(entry: Entry, time: Duration): CoapResponse {
            val left = entry.response.options.maxAge.seconds - (time - entry.asOf)
            return entry.response.withOptions { maxAge(left.inWholeSeconds.coerceAtLeast(0)) }
        }

        /** RFC 7641 §3.3.1, RFC 9175 §2.2.1: Observe and Echo are about the one exchange that brought them. */
        fun withoutMomentary(response: CoapResponse): CoapResponse {
            val momentary = listOf(CoapOptions.OBSERVE.number, CoapOptions.ECHO.number)
            if (momentary.none { it in response.options }) return response
            return response.withOptions { momentary.forEach { remove(it) } }
        }

        /**
         * [stored] as the 2.03 [valid] updates it (RFC 7252 §5.9.1.3): with its Max-Age, or the default when it has none, and
         * with its options in place of those of each safe-to-forward number it carries.
         */
        fun validated(stored: CoapResponse, valid: CoapResponse): CoapResponse = stored.withOptions {
            val replaced = valid.options.filter { it.number and UNSAFE == 0 || it.number == CoapOptions.MAX_AGE.number }
            remove(CoapOptions.MAX_AGE.number)
            replaced.forEach { remove(it.number) }
            addAll(replaced)
        }
    }
}
