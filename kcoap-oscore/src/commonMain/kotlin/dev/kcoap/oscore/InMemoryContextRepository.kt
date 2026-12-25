package dev.kcoap.oscore

import dev.kcoap.common.toHex
import kotlin.time.Duration
import kotlin.time.TimeMark
import kotlin.time.TimeSource
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * A [MutableSecurityContextRepository] in memory, which finds a context by its Recipient ID and ID Context with one
 * map lookup, however many it holds: a request names them in the clear, so anybody can make a server look.
 *
 * It tells two kinds of context apart by how they came:
 * - Those put in with [add] are **provisioned**: configuration of the application, which stay until they are removed.
 * - Those put in with [addIfAbsent], as kcoap-edhoc-oscore's `EdhocServer` does, are **established** by a peer, any
 *   time and as often as it likes. There are at most [maxEstablishedContexts], each for [establishedLifetime] at most.
 *
 * A further established context evicts another: one that expired, else the oldest that was not used lately. Used means
 * that a request under it was accepted, or that this side sent one; a lookup is no use, since a request that was
 * recorded and sent again, or forged, causes one too. A context with a live observation is never evicted
 * ([SecurityContext.isObserved]): its client may be silent for good reasons, and would hear nothing more without being
 * told. When every established context has one, [addIfAbsent] returns false, and EDHOC fails the new handshake. So
 * keep the bound above the server's `maxObservers`, as the default is above that one's.
 *
 * An evicted or expired client runs EDHOC again ([MutableSecurityContextRepository]). RFC 9528 sets no lifetime for
 * the keys of a session; [establishedLifetime] is for an application that wants each client to authenticate again
 * after a time, however often it uses its context. An observation ends then as well.
 *
 * Thread safe: one repository serves every request and every handshake of a server at once.
 *
 * @param maxEstablishedContexts how many established contexts are held, at least 1.
 * @param establishedLifetime how long an established context is found, from [addIfAbsent] on; without a limit by
 *   default. There is no timer: an expired context is dropped when it is looked for or its place is needed.
 * @param timeSource the clock of [establishedLifetime].
 */
public class InMemoryContextRepository(
    private val maxEstablishedContexts: Int,
    private val establishedLifetime: Duration = Duration.INFINITE,
    private val timeSource: TimeSource = TimeSource.Monotonic,
) : MutableSecurityContextRepository {
    init {
        require(maxEstablishedContexts >= 1) { "maxEstablishedContexts must be at least 1" }
        require(establishedLifetime.isPositive()) { "establishedLifetime must be positive" }
    }

    /** At most [DEFAULT_MAX_ESTABLISHED_CONTEXTS] established contexts, without a lifetime. */
    public constructor() : this(DEFAULT_MAX_ESTABLISHED_CONTEXTS)

    /** A [context] and the pair it is held under. Compared by identity. */
    private class Entry(val context: SecurityContext, val isEstablished: Boolean, val expires: TimeMark?) {
        val recipientId = context.recipientId.toHex()
        val idContext = key(context.idContext)
        val isExpired: Boolean get() = expires?.hasPassedNow() == true
    }

    private val lock = Mutex()

    /** Every entry by Recipient ID, then by ID Context; under [lock]. */
    private val entries = HashMap<String, HashMap<String, Entry>>()

    /** The established entries, the next one to be considered for eviction first; under [lock]. */
    private val established = LinkedHashSet<Entry>()

    /** Adds [context] as a provisioned one, replacing any context with the same Recipient ID and ID Context. */
    override suspend fun add(context: SecurityContext) {
        lock.withLock { put(Entry(context, isEstablished = false, expires = null)) }
    }

    /**
     * Adds [context] as an established one and returns true, unless a context with the same Recipient ID and ID Context
     * is present, or there is no room for it since every established context has a live observation.
     */
    override suspend fun addIfAbsent(context: SecurityContext): Boolean = lock.withLock {
        val expires = if (establishedLifetime.isFinite()) timeSource.markNow() + establishedLifetime else null
        val entry = Entry(context, isEstablished = true, expires)
        if (held(entry.recipientId, entry.idContext) != null || !makeRoom()) return@withLock false
        put(entry)
        true
    }

    override suspend fun remove(context: SecurityContext): Boolean = lock.withLock {
        val entry = held(context.recipientId.toHex(), key(context.idContext))
        if (entry?.context !== context) return@withLock false
        drop(entry)
        true
    }

    /**
     * Without a 'kid context' in the request, a context is found by Recipient ID alone when exactly one
     * context has it (RFC 8613 §3.3 recommends unique Recipient IDs).
     */
    override suspend fun find(recipientId: ByteArray, idContext: ByteArray?): SecurityContext? = lock.withLock {
        val id = recipientId.toHex()
        val entry = held(id, key(idContext)) ?: if (idContext == null) onlyOneOf(id) else null
        entry?.context
    }

    /** The entry of exactly this pair, unless it expired. Under [lock]. */
    private fun held(recipientId: String, idContext: String): Entry? {
        val entry = entries[recipientId]?.get(idContext) ?: return null
        if (!entry.isExpired) return entry
        drop(entry)
        return null
    }

    /** The entry of [recipientId] when there is one only, whatever its ID Context. Under [lock]. */
    private fun onlyOneOf(recipientId: String): Entry? {
        var only: Entry? = null
        for (entry in entries[recipientId]?.values.orEmpty()) {
            if (entry.isExpired) continue
            if (only != null) return null
            only = entry
        }
        return only
    }

    /** Under [lock]. */
    private fun put(entry: Entry) {
        entries.getOrPut(entry.recipientId) { HashMap() }.put(entry.idContext, entry)?.let { established -= it }
        if (entry.isEstablished) established += entry
    }

    /** Under [lock]. */
    private fun drop(entry: Entry) {
        established -= entry
        val ofRecipient = entries[entry.recipientId] ?: return
        ofRecipient -= entry.idContext
        if (ofRecipient.isEmpty()) entries -= entry.recipientId
    }

    /**
     * Makes sure that one more established context fits, and says whether it does: the second-chance algorithm. The
     * oldest entry goes unless its context was used since it was last passed over here; one that is passed over loses
     * that mark and its place in the order. So the requests under a context only set a flag, and take no lock here. When
     * the first round finds every context marked or observed, the second decides without the marks, since a request may
     * set one again meanwhile. Under [lock].
     */
    private fun makeRoom(): Boolean {
        if (established.size < maxEstablishedContexts) return true
        val expired = established.filter { it.isExpired }
        if (expired.isNotEmpty()) {
            expired.forEach(::drop)
            return true
        }
        val evicted = passOverUntil { !it.isObserved && !it.isUsed } ?: passOverUntil { !it.isObserved } ?: return false
        drop(evicted)
        return true
    }

    /**
     * The oldest established entry whose context [isEvictable], or null; those before it lose their mark and go to the
     * end of the order. They are moved once it is found: a linked set of Kotlin/Native, JS and Wasm finds its first
     * element slowly after many of those before it were removed, so taking the first one again and again would cost the
     * square of their number. Under [lock].
     */
    private inline fun passOverUntil(isEvictable: (SecurityContext) -> Boolean): Entry? {
        val passedOver = ArrayList<Entry>()
        var found: Entry? = null
        for (entry in established) {
            if (isEvictable(entry.context)) {
                found = entry
                break
            }
            entry.context.isUsed = false
            passedOver += entry
        }
        for (entry in passedOver) {
            established -= entry
            established += entry
        }
        return found
    }

    public companion object {
        /**
         * How many established contexts are held by default: twice the default of the CoAP server's `maxObservers`, so
         * that observations alone cannot keep new clients out.
         */
        public const val DEFAULT_MAX_ESTABLISHED_CONTEXTS: Int = 20_000

        /** [idContext] as a key; none is another one than an empty one (RFC 8613 §3.1). */
        private fun key(idContext: ByteArray?): String = idContext?.toHex() ?: "-"
    }
}
