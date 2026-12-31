package dev.kcoap.edhoc.oscore

import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.EdhocSession
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.SecurityContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * An [EdhocSessionListener] that keeps one OSCORE context for each client credential in [contexts]: when a client
 * completes EDHOC again, its older context is removed. Without it the old one stays until the repository evicts it, and
 * with it the observations the client made under it. The older one may also be a context that the application derived
 * anew after [EdhocSession.keyUpdate] and put in the place of the first.
 *
 * ```
 * val contexts = InMemoryContextRepository()
 * val edhoc = EdhocServer(config, crypto, contexts, listener = OneContextPerCredential(contexts))
 * ```
 *
 * **Only where each device has a credential of its own.** Of several that share one, the last to run EDHOC locks out
 * the others, which then run it again, and so on. So it is not the default of [EdhocServer].
 *
 * **A renewed token is another credential**, also when the key in it is the same, so a client that comes with one keeps
 * the context of the old token as well. For clients with tokens (CWT), say in [clientOf] what stays the same:
 *
 * ```
 * OneContextPerCredential(contexts, clientOf = { it.verifiedClaims?.subject ?: it })
 * ```
 *
 * A token that an issuer signed is known by its claims, not by its bytes: whoever has it can add to its unprotected
 * headers, or turn an ECDSA signature into its twin, and would have another credential each time.
 *
 * What the client still sends under the old context gets OSCORE's 4.01 "Security context not found" (RFC 8613 §8.2),
 * and an observation made with it ends without a message when the next notification is due; a client that ran EDHOC
 * again makes its observations again. [PeerSecurity.install] does the same on the client's side.
 *
 * @param contexts the repository that the [EdhocServer] with this listener puts its contexts in.
 * @param clientOf tells the clients apart: credentials with equal results are the same client's. By default, and
 *   wherever this answers with the credential itself, each credential is a client of its own. **Take only what is
 *   verified**, so not [dev.kcoap.edhoc.AuthenticationCredential.claimsSet]: a client that got the result of another
 *   one removes its context. With several issuers that name their devices as they like, put the issuer into it.
 * @param next gets every session after that, as [EdhocSessionListener.onEstablished] says.
 */
public class OneContextPerCredential(
    private val contexts: MutableSecurityContextRepository,
    private val clientOf: (AuthenticationCredential) -> Any = { it },
    private val next: EdhocSessionListener? = null,
) : EdhocSessionListener {
    private val lock = Mutex()

    /** The newest context of each client, some of which the repository may have dropped since; under [lock]. */
    private val latest = HashMap<Any, SecurityContext>()

    /** How many entries [latest] may have before it is worth asking which are out of date; under [lock]. */
    private var limit = MIN_LIMIT

    override suspend fun onEstablished(session: EdhocSession, context: SecurityContext) {
        val client = identify(session.peerCredential)
        lock.withLock {
            // First, and under the lock: when it fails, so does the handshake, and the old context is still known here.
            val old = latest[client]
            if (old != null && !contexts.remove(old)) {
                // Not the new context, which may have got the identifiers of one that the repository dropped.
                inPlaceOf(old, client)?.takeIf { it !== context }?.let { contexts.remove(it) }
            }
            if (latest.size >= limit) forgetDropped()
            latest[client] = context
        }
        next?.onEstablished(session, context)
    }

    /** What [clientOf] says, with a token as something that its bearer cannot make another one of. */
    private fun identify(credential: AuthenticationCredential): Any {
        val client = clientOf(credential)
        return (client as? AuthenticationCredential)?.verifiedClaims?.let { IssuedClaims(it.encoded) } ?: client
    }

    /**
     * The context of [client] that has the identifiers of [old]: [old] itself, or one from a key update (RFC 9528
     * Appendix H). Null when there is none, or when another client got the Recipient ID since.
     */
    private suspend fun inPlaceOf(old: SecurityContext, client: Any): SecurityContext? =
        contexts.find(old.recipientId, old.idContext)
            ?.takeIf { it === old || (it.identity as? EdhocIdentity)?.peerCredential?.let(::identify) == client }

    /** Lets go of the contexts, and so the keys, that the repository evicted or the application removed or replaced. */
    private suspend fun forgetDropped() {
        val entries = latest.entries.iterator()
        while (entries.hasNext()) {
            val entry = entries.next()
            val inUse = inPlaceOf(entry.value, entry.key)
            if (inUse == null) entries.remove() else entry.setValue(inUse)
        }
        // Twice what is in use, so that a handshake pays for two lookups on average, however many clients there are.
        limit = maxOf(MIN_LIMIT, 2 * latest.size)
    }

    /** Test hook: how many contexts are held here. */
    internal suspend fun size(): Int = lock.withLock { latest.size }

    /** The bytes that an issuer signed, compared by content. */
    private class IssuedClaims(private val encoded: ByteArray) {
        override fun equals(other: Any?): Boolean = other is IssuedClaims && encoded.contentEquals(other.encoded)

        override fun hashCode(): Int = encoded.contentHashCode()
    }

    private companion object {
        const val MIN_LIMIT = 16
    }
}
