package dev.kcoap.edhoc.oscore

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.ConnectionIdentifierProvider
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.SecurityContext
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * The OSCORE contexts of one client, so that each EDHOC session gets a C_I that none of them has (RFC 9668 §4.1.1, RFC
 * 9528 §3.3.3): "The Initiator MUST choose a C_I that is neither used in any current EDHOC session as this peer's EDHOC
 * connection identifier nor the Recipient ID in a current OSCORE Security Context where the ID Context is not present."
 *
 * [PeerSecurity] has one, which the handshakes of its client use ([EdhocClientHandshake.over]) and which it keeps in step
 * with the protections installed. A client without `PeerSecurity` makes one, gives it to every handshake, and removes
 * from [repository] the contexts it no longer uses.
 *
 * A handshake asks the [ConnectionIdentifierProvider] of its configuration again while what that chooses is taken. When
 * the one-byte identifiers of [ConnectionIdentifierProvider.Random] run out, it draws longer ones. When another provider
 * offers only identifiers that are taken, the handshake fails before anything is sent.
 *
 * @param repository where the handshakes put the contexts they derive. Its own by default, which holds
 *   [InMemoryContextRepository.DEFAULT_MAX_ESTABLISHED_CONTEXTS] contexts and forgets those not used lately; that ends no
 *   protection, only what this class knows of it. An endpoint that is a server as well may give the repository of its
 *   `OscoreServer`, and then C_I differs from the Recipient IDs there too. **It then also accepts requests from the
 *   servers its handshakes were with**, under these contexts (RFC 8613 §3.1: the endpoints may swap roles). Without that,
 *   kcoap's client and server never look for each other's contexts, and one Recipient ID in both confuses neither.
 */
public class ClientContexts(
    public val repository: MutableSecurityContextRepository = InMemoryContextRepository(),
) {
    private val lock = Mutex()

    /** The C_I of the sessions in progress, until their contexts are in [repository]; under [lock]. */
    private val reserved = HashSet<ConnectionIdentifier>()

    /**
     * The C_I of one handshake, chosen by [provider]. One at a time: when message_1 goes out again with another cipher
     * suite, the first session is over (RFC 9528 §6.3) and its C_I free.
     */
    internal inner class Reservation(
        private val provider: ConnectionIdentifierProvider,
    ) : ConnectionIdentifierProvider {
        /** Under [lock]. */
        private var held: ConnectionIdentifier? = null

        override suspend fun choose(crypto: CryptoBackend, peer: ConnectionIdentifier?): ConnectionIdentifier {
            repeat(MAX_ATTEMPTS) {
                val candidate = provider.choose(crypto, peer)
                if (take(candidate)) return candidate
            }
            if (provider === ConnectionIdentifierProvider.Random) {
                for (length in 2..MAX_LENGTH) {
                    repeat(ATTEMPTS_PER_LENGTH) {
                        val candidate = ConnectionIdentifier(crypto.randomBytes(length))
                        if (take(candidate)) return candidate
                    }
                }
            }
            throw EdhocException(EdhocError.unspecified("No free connection identifier"))
        }

        /**
         * Reserves [candidate] unless it is in use. The reservation comes first and the repository is asked outside the
         * lock: a session keeps its C_I until its context is in [repository], so none can appear there in between.
         */
        private suspend fun take(candidate: ConnectionIdentifier): Boolean {
            val isFree = lock.withLock {
                held?.let(reserved::remove)
                held = candidate.takeIf(reserved::add)
                held != null
            }
            if (!isFree) return false
            if (repository.find(candidate.bytes, null) == null) return true
            release()
            return false
        }

        /** Gives the C_I back, if it was not already. */
        suspend fun release(): Unit = lock.withLock {
            held?.let(reserved::remove)
            held = null
        }

        /**
         * Puts the [context] of the session into [repository], which keeps its C_I from now on. False when another
         * writer of the repository took the C_I meanwhile, or it has no room.
         */
        suspend fun keep(context: SecurityContext): Boolean {
            try {
                val isKept = repository.addIfAbsent(context)
                release()
                return isKept
            } catch (e: Throwable) {
                // It may have been added all the same. Only this very context is removed.
                withContext(NonCancellable) { remove(context, e) }
                throw e
            }
        }

        private suspend fun remove(context: SecurityContext, reason: Throwable) {
            try {
                repository.remove(context)
            } catch (e: Exception) {
                reason.addSuppressed(e)
            }
        }
    }

    private companion object {
        const val MAX_ATTEMPTS = 16
        const val ATTEMPTS_PER_LENGTH = 8

        /** As long as `EdhocServer`'s: the longest Recipient ID of every AEAD algorithm (RFC 8613 §3.3). */
        const val MAX_LENGTH = 7
    }
}
