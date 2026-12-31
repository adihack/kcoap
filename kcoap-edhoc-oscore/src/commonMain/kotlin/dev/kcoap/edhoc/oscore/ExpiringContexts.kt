package dev.kcoap.edhoc.oscore

import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.SecurityContext
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Instant

/**
 * [contexts] without those of EDHOC peers whose credential has expired: from the `exp` claim of a CWT or CCS on (RFC
 * 8392 §3.1.4), and after the notAfter of a certificate. Without it a context lives as long as the repository keeps it,
 * since EDHOC looks at the credential during the handshake only.
 *
 * ```
 * val contexts = ExpiringContexts(InMemoryContextRepository())
 * val edhoc = EdhocServer(config, crypto, contexts)
 * val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
 * ```
 *
 * Give it to both, as here. A client whose context expired is answered like one that the server does not know, 4.01
 * "Security context not found", and runs EDHOC again, with a new token if it has one by then.
 *
 * Its observations end when the next notification would go out (ADR 0019). An observation of a resource that never
 * changes stays, and counts against `maxObserversPerPeer`, until somebody asks: call `CoapServer.recheckObservations()`
 * now and then.
 *
 * **It goes by what the credential says, also when that is a pinned one**, whose times the handshake did not check. A
 * pinned certificate past its notAfter does not connect any more: [addIfAbsent] refuses the context, and the handshake
 * fails as it does for a credential that is not trusted.
 *
 * Contexts that EDHOC did not establish, and those of a credential without an end, are left alone.
 *
 * @param contexts holds the contexts, and bounds their number.
 * @param clock what the times are compared with.
 * @param clockTolerance how long after its end a credential still counts. Give it the value that the validator of the
 *   credentials has, such as [dev.kcoap.cose.TrustedIssuers]: with a smaller one here, a token that is accepted only by
 *   the tolerance there fails the handshake.
 * @throws IllegalArgumentException when [clockTolerance] is negative or infinite.
 */
public class ExpiringContexts(
    private val contexts: MutableSecurityContextRepository,
    private val clock: Clock = Clock.System,
    private val clockTolerance: Duration = Duration.ZERO,
) : MutableSecurityContextRepository by contexts {
    init {
        require(!clockTolerance.isNegative() && clockTolerance.isFinite()) {
            "clockTolerance must be neither negative nor infinite"
        }
    }

    /**
     * The context that [contexts] finds, unless its peer's credential has expired. Then it is removed, and null is the
     * answer.
     */
    override suspend fun find(recipientId: ByteArray, idContext: ByteArray?): SecurityContext? {
        val context = contexts.find(recipientId, idContext) ?: return null
        if (context.expiredCredential() == null) return context
        contexts.remove(context)
        return null
    }

    /**
     * As [contexts] does it.
     *
     * @throws EdhocException when the credential of the peer has expired already, which fails the handshake.
     */
    override suspend fun addIfAbsent(context: SecurityContext): Boolean {
        context.expiredCredential()?.let { credential ->
            // The peer gets the answer of every failed authentication, and this side's log the reason.
            throw EdhocException(
                EdhocError.unspecified("Authentication failed"), "The credential of the peer has expired: $credential",
            )
        }
        return contexts.addIfAbsent(context)
    }

    /** The credential of the peer behind this context if it has expired. */
    private fun SecurityContext.expiredCredential(): AuthenticationCredential? =
        (identity as? EdhocIdentity)?.peerCredential?.takeIf { it.isExpiredAt(clock.now()) }

    private fun AuthenticationCredential.isExpiredAt(now: Instant): Boolean {
        val expirationTime = claimsSet?.expirationTime
        val notAfter = certificate?.notAfter
        // A token is not accepted "on or after" its time, and a certificate is valid "through" its (RFC 5280 §4.1.2.5).
        return (expirationTime != null && now >= expirationTime + clockTolerance) ||
            (notAfter != null && now > notAfter + clockTolerance)
    }
}
