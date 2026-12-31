package dev.kcoap.oscore

import dev.kcoap.common.KcoapException
import kotlin.coroutines.cancellation.CancellationException

/**
 * Finds the Recipient Context for an incoming request by its 'kid' and optional 'kid context'
 * (RFC 8613 §8.2 step 2). Implementations may derive a context on demand, as Appendix B.2 and EDHOC do.
 *
 * [OscoreServer] asks for every request, and again before every notification of an observation, whether the context of
 * its registration is still the one held here: that very object, so an implementation returns one instance per
 * context, which [SecurityContext.derive] requires anyway. A context it no longer finds, or an exception, ends the
 * observation. A context with another Recipient ID than the one asked for counts as none.
 */
public fun interface SecurityContextRepository {
    /**
     * The context whose Recipient ID is [recipientId] and, if not null, whose ID Context is [idContext], or null.
     *
     * @throws OscoreException when it has to be derived first and cannot be, as in [ServerRederivation].
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun find(recipientId: ByteArray, idContext: ByteArray?): SecurityContext?
}

/**
 * A [SecurityContextRepository] that contexts are added to and removed from while the server runs: where
 * kcoap-edhoc-oscore's `EdhocServer` puts the context of every EDHOC session it completes (RFC 9528
 * Appendix A.1), and where an application keeps the contexts it provisions or retires. [InMemoryContextRepository]
 * is the implementation kcoap ships.
 *
 * A context is held under its Recipient ID and ID Context, the pair a request names with 'kid' and 'kid context'
 * ([find]); RFC 8613 §3.3 makes that pair unique among the Recipient Contexts, so one pair holds one context.
 *
 * **Bound it.** Contexts from EDHOC accumulate: every completed handshake adds one, nothing in kcoap removes
 * them, and every client the server's EDHOC configuration trusts can run handshakes. [InMemoryContextRepository] keeps
 * a number of them, and evicts one that was not used lately for a new one. An implementation of the application's
 * has a bound too, and evicts, say, the oldest context that is not [SecurityContext.isObserved]. It must not go by
 * [find]: a request names a context in the clear, so anybody can have one found, and a client that only receives
 * notifications sends nothing.
 * Eviction costs the client only a new handshake, but its next request gets one of two unprotected errors
 * (RFC 8613 §8.2): 4.01 "Security context not found" while its Recipient ID is free, or 4.00 "Decryption
 * failed" once `EdhocServer` has given that Recipient ID, a C_R it may choose again, to another client. From a
 * server that may have evicted its context, a client takes either answer as "run EDHOC again".
 *
 * **Persisting contexts** is safe only for contexts whose Sender Sequence Numbers a durable [SequenceNumberStore]
 * has held from their first derivation, as [SecurityContext.derive] describes; a repository that keeps them
 * across restarts derives them again from their parameters and that store.
 *
 * Implementations are called from the request handling of many peers at once and must be safe for that.
 */
public interface MutableSecurityContextRepository : SecurityContextRepository {
    /** Adds [context], replacing any context with the same Recipient ID and ID Context. */
    public suspend fun add(context: SecurityContext)

    /**
     * Adds [context] unless a context with the same Recipient ID and ID Context is present, in one step that no
     * other writer can interleave with, and returns whether it did. A writer that must never replace another's
     * context uses this instead of [add]: `EdhocServer` adds every context it derives this way, and fails the
     * handshake when the Recipient ID was taken meanwhile (RFC 9668 §4.1.2). A bounded repository without room
     * returns false as well.
     *
     * @throws KcoapException to refuse the context, which fails the handshake as well: kcoap-edhoc-oscore's
     *   `ExpiringContexts` does so for a credential that has expired.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun addIfAbsent(context: SecurityContext): Boolean

    /**
     * Removes [context] itself, in one step that no other writer can interleave with, and returns whether it did:
     * only when [context] is the very context held under its Recipient ID and ID Context. A context that has
     * been replaced or evicted already leaves the newer one in place, so a late removal, such as an expiry timer
     * or a second revocation, never takes out another client's context that got the same Recipient ID since.
     *
     * This is how an application revokes a client. Requests under [context] get 4.01 from now on, and an observation
     * registered under it ends when the next notification would go out, or at `CoapServer.recheckObservations()`,
     * without a message: nothing may be protected with [context] any more (RFC 8613 §8.3). A Q-Block body that is under
     * way stops as well. One notification or block that was being encrypted meanwhile may still go. To tell the client,
     * withdraw its right in the resource's `AccessPolicy` and call that function before its context is removed.
     */
    public suspend fun remove(context: SecurityContext): Boolean
}
