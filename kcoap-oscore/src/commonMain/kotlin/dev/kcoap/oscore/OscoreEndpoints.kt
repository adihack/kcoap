package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.security.proxiedOrigin
import dev.kcoap.common.InternalKcoapApi
import dev.kcoap.common.KcoapException
import dev.kcoap.common.readUnsigned
import dev.kcoap.common.toHex
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Chooses the security context for an outgoing request. Null means no context: [OscoreClient] then fails the
 * request with [MessageSecurityException] unless it was built with `allowUnprotected`, when null sends the
 * request in plaintext (ADR 0008).
 *
 * **One context for each server.** Give a context to one [Endpoint] only, and let no two servers share a Master Secret
 * with the same IDs (RFC 8613 §4.1.3.2: "Different servers SHALL have different security contexts"). OSCORE does not
 * protect the address, Uri-Host, Uri-Port and Proxy-Scheme of a request. Somebody on the path can therefore send a
 * request meant for one server to another, and whatever has the same context there runs it. So choose by [peer][contextFor],
 * and have an unknown one answered with null. A forward-proxy is one peer for many servers, so there choose by
 * [request.proxiedOrigin(peer)][proxiedOrigin]. Not by the Uri-Host: two servers on two ports of a host have the same, and
 * one on the proxy's own host has none.
 *
 * A client with a response cache (kcoap-coap's `CoapClientConfig.responseCache`) asks once more for each GET and FETCH,
 * before it looks for a response, so an answer should be quick and change nothing.
 */
public fun interface ClientContextResolver {
    /**
     * The context for [request] to [peer], or null for none.
     *
     * @throws OscoreException when there should be one and it cannot be derived, as in [ClientRederivation].
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun contextFor(peer: Endpoint, request: CoapMessage): SecurityContext?
}

/**
 * The peer behind an OSCORE request: its Sender ID (our Recipient ID) and the ID Context. The default
 * [SecurityContext.identity]; a context EDHOC established carries kcoap-edhoc-oscore's `EdhocIdentity`, which
 * holds this one and the peer's credential.
 */
public class OscoreIdentity(recipientId: ByteArray, idContext: ByteArray?) : SecurityIdentity {
    private val rid = recipientId.copyOf()
    private val idc = idContext?.copyOf()

    public val recipientId: ByteArray get() = rid.copyOf()
    public val idContext: ByteArray? get() = idc?.copyOf()

    override val description: String get() = "OSCORE rid=${rid.toHex()}" + (idc?.let { " idc=${it.toHex()}" } ?: "")

    override fun equals(other: Any?): Boolean = other is OscoreIdentity && rid.contentEquals(other.rid) && idc.contentEquals(other.idc)

    override fun hashCode(): Int = rid.contentHashCode()

    override fun toString(): String = description
}

/**
 * The OSCORE client side for the CoAP stack: protects requests with the context [contexts] picks and
 * verifies the responses, including Observe notifications with their replay protection
 * (RFC 8613 §4.1.3.5.2, §7.4.1).
 *
 * **Replay of responses** (§7.4). A response is bound to its request, and a request takes one response, so a
 * second response to the same request is rejected, with or without a Partial IV. Two kinds of request take
 * several:
 * - An Observe registration takes notifications: at most one without a Partial IV, which counts as the oldest
 *   (§4.1.3.5.2), and the others with a Partial IV above the Notification Number (§7.4.1, §8.4.2). A response
 *   without an Inner Observe option is verified as a non-Observe response (§4.1.3.5.2), so it takes one of
 *   those, which ends the observation.
 * - A request carrying an Inner Q-Block1 or Q-Block2 option (RFC 9177 §4) takes the responses of its body:
 *   the blocks of a Q-Block2 set and the sets that follow on its token, or a 2.31, 4.08s and the final
 *   response on the token of a Q-Block1 block (§4.3, §4.4, §10). At most one of them may reuse the request's
 *   nonce, without a Partial IV (§8.3 step 3); every other one must carry a Partial IV the request has not
 *   seen, within [SecurityContextParameters.replayWindowSize] (32 by default, §3.2.2) of the highest it has
 *   seen. That is an RFC 6347 sliding window per request, like the server's per context, so the blocks of a
 *   set may arrive in any order. A replayed or too old block is dropped like a response that fails
 *   verification (§8.4 step 8), and its body asks for it again (RFC 9177 §4.4).
 *
 * **Notification bodies** (RFC 9177 §4.5). A registration that carries Inner Q-Block gets its notifications as
 * Q-Block2 bodies, and every block of a body is a notification with a Partial IV of its own (§4.1.3.5.2), so a
 * block overtaken by a later one arrives below the Notification Number. §7.4.1 requires only that a Partial IV
 * received before is refused; refusing everything at or below the Notification Number is a rule it lets an
 * application choose, and for such a registration it would drop every block that arrives out of order. Its
 * notifications are therefore checked against the request's window, like the other responses of a Q-Block
 * body, and freshness, which §4.1.3.5.2 takes from the highest Partial IV whatever the order of arrival, is
 * decided per body: the blocks of one body carry one ETag (RFC 9177 §4.4) and one Observe value (§4.5), which
 * makes them one notification. A notification below the Notification Number passes only as a block of the
 * body whose block holds the highest Partial IV so far; a block of an older body, an older notification of one
 * message, or one without a Partial IV once a later one came, is stale and dropped. So the stack gets only
 * notifications that are the freshest or part of the freshest body, as [ProtectedRequest.unprotectResponse]
 * asks. A registration without Inner Q-Block keeps the strict order.
 *
 * Several responses to one request fall outside RFC 8613's single-response model, so the CoAP stack uses
 * Q-Block under OSCORE only where both sides opt in (`QBlockClientConfig.withMessageSecurity` and
 * `QBlockServerConfig.withMessageSecurity` of kcoap-coap); otherwise protected bodies use Inner Block1 and
 * Block2 (RFC 7959; RFC 8613 §4.1.3.4.1), one response per block.
 *
 * **Unprotected responses** are not authenticated ([UnprotectedResponses]). The unprotected 4.xx and 5.xx
 * errors of OSCORE and of intermediaries (§8.2) are handed on as [ResponseVerification.Unverified], to every
 * request alike, and the stack acts on nothing in them: it ends a request that has no verified response yet,
 * and an established observation ignores them (ADR 0008). Any other unprotected response is dropped like one
 * that fails verification.
 *
 * **No context.** A request for which [contexts] returns null fails with [MessageSecurityException] before
 * anything is sent, so a missing context never sends plaintext silently; kcoap-coap's client reports it as
 * `CoapException.Reason.SECURITY` with it as cause, as it does any failure here. With [allowUnprotected], null sends
 * the request unprotected instead, for a client that talks OSCORE to some servers and plain CoAP to others.
 *
 * **Appendix B.2.** Given a [ClientRederivation], it also reads the 4.01 of a server that does not know the context of
 * a request, and has the stack send the request again in the new context where that is safe.
 *
 * **Response cache.** Every [SecurityContext] object is a scope of its own ([cacheScope]): a client with a response cache
 * serves what came under one context only to requests that would go out under it, never to those of another context with
 * the same server, of one derived anew, or without a context.
 *
 * @param allowUnprotected whether a request [contexts] finds no context for goes out unprotected; false by
 *   default, which fails it.
 */
@OptIn(ExperimentalAtomicApi::class)
public class OscoreClient(
    private val contexts: ClientContextResolver,
    loggerFactory: LoggerFactory = LoggerFactory.Global,
    private val allowUnprotected: Boolean = false,
) : ClientMessageSecurity {
    private val log = loggerFactory.logger(LogTags.OSCORE).child("client")

    /** Protects every request with [context], so for a client of one server only ([ClientContextResolver] says why). */
    public constructor(context: SecurityContext, loggerFactory: LoggerFactory = LoggerFactory.Global) :
        this(OnlyContext(context), loggerFactory)

    /** For every request the same one. */
    private class OnlyContext(val context: SecurityContext) : ClientContextResolver {
        override suspend fun contextFor(peer: Endpoint, request: CoapMessage): SecurityContext = context
    }

    /** The context of a client that has one for every request, for kcoap-edhoc-oscore; null when it asks a resolver. */
    @InternalKcoapApi
    public val onlyContext: SecurityContext? get() = (contexts as? OnlyContext)?.context

    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest? {
        val context = contexts.contextFor(peer, request) ?: return noContext(request, peer)
        return protect(request, peer, context)
    }

    private suspend fun protect(request: CoapMessage, peer: Endpoint, context: SecurityContext): ProtectedRequest {
        val isSilent = (request.options.noResponse ?: 0) and NO_RESPONSE_AT_ALL == NO_RESPONSE_AT_ALL
        if (isSilent && context.clientRun?.isUseless == true) {
            throw MessageSecurityException(
                "The server does not know $context and would answer that; send a request that wants a response first " +
                    "(RFC 8613 Appendix B.2)",
            )
        }
        val (protected, binding) = try {
            OscoreProtection.protectRequest(context, request)
        } catch (e: OscoreException) {
            throw e.toMessageSecurityException()
        }
        log.debug { "Protected ${request.code} for $peer with $context, piv=${binding.requestPiv.toHex()}" }
        return ClientExchange(protected, binding, peer, request.code, isSilent)
    }

    /**
     * True: the server has the context already, so it verifies the blocks of a body in any order. With a
     * [ClientRederivation] it may have none yet, and one block cannot bring it, so this waits for a request under way
     * that does, or fails when there is none, on which kcoap-coap's client sends the body in RFC 7959 blocks.
     */
    override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean): Boolean {
        val run = contexts.contextFor(peer, request)?.clientRun ?: return true
        return try {
            run.association.isReadyForBody(mayWait)
        } catch (e: OscoreException) {
            throw e.toMessageSecurityException()
        }
    }

    /**
     * The scope of the context that [request] to [peer] would be protected with, [CacheScope.Unprotected] when it would go
     * out unprotected, or null when it would fail. Takes no sequence number.
     */
    override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? {
        val context = contexts.contextFor(peer, request) ?: return if (allowUnprotected) CacheScope.Unprotected else null
        return context.cacheScope
    }

    /** No context for [request]: plaintext when [allowUnprotected] says so, otherwise a failure (fail closed). */
    private fun noContext(request: CoapMessage, peer: Endpoint): ProtectedRequest? {
        if (allowUnprotected) {
            log.debug { "No OSCORE context for ${request.code} ${request.options.path} to $peer; sent unprotected" }
            return null
        }
        // Without the path, which the request was to hide; the caller gets the exception.
        log.debug { "No OSCORE context for ${request.code} to $peer; not sent" }
        throw MessageSecurityException("No OSCORE context for $peer")
    }

    private inner class ClientExchange(
        override val message: CoapMessage,
        private val binding: RequestBinding,
        private val peer: Endpoint,
        /** The method, which only the inner message has. */
        private val method: CoapCode,
        /** Whether it wants no response, which is in the inner message, too. */
        private val isSilent: Boolean,
    ) : ProtectedRequest {
        override val cacheScope: CacheScope get() = binding.context.cacheScope

        /**
         * With the context of this request, which the resolver may not know any more. Null once a [ClientRederivation]
         * gave it up, since the server lost it.
         */
        override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int): ProtectedRequest? =
            if (binding.context.isGivenUp) null else protect(request, peer, binding.context)

        /** What the context is to a [ClientRederivation], if one derived it. */
        private val run = binding.context.clientRun

        /** What [run] had for [ClientRederivation.Run.answers] when the request went out. */
        private val answersBefore = run?.answers ?: 0

        /** And for [ClientRederivation.Run.isWrapped]. */
        private val wasWrapped = run?.isWrapped == true

        /** The association that counts this request as one that may bring a context, until the exchange ends. */
        private val counting = AtomicReference(run?.takeIf { it.isUseless }?.association?.also { it.started() })

        private val lock = Mutex()

        /** Whether a response without a Partial IV used the request's nonce (§8.3 step 3), which one may. */
        private var usedRequestNonce = false

        /** How many responses that are not notifications were accepted. */
        private var responses = 0

        /** The highest Partial IV of the notifications (§4.1.3.5.2, §7.4.1), -1 before the first one with one. */
        private var notificationNumber: Long = -1

        /**
         * The Partial IVs of the responses to a request that takes several, notifications included, from the
         * first such response on.
         */
        private var responseWindow: ReplayWindow? = null

        /**
         * For a registration carrying Inner Q-Block: the ETag of the notification body whose block holds the
         * [notificationNumber], or null when that notification is not a Q-Block2 block (RFC 9177 §4.5).
         */
        private var freshestBody: ByteArray? = null

        override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
            if (response.options.oscore == null) {
                // OSCORE errors are sent unprotected (RFC 8613 §8.2) and are not authenticated: the stack is told so
                // and acts on nothing in them (UnprotectedResponses).
                val unverified = UnprotectedResponses.classify(response)
                if (unverified == null) {
                    log.debug { "Dropped an unprotected ${response.code} to an OSCORE request" }
                    throw MessageSecurityException("Unprotected ${response.code} to an OSCORE request")
                }
                log.debug { "Unverified ${response.code}: ${unverified.reason}" }
                return unverified
            }
            val (decrypted, piv) = try {
                val r2 = run?.let { Rederivation.r2Of(response, binding.context) }
                if (r2 != null) return beginAgain(run, response, r2)
                OscoreProtection.unprotectResponse(binding, response)
            } catch (e: OscoreException) {
                log.debug { "Dropped a response: ${e.message}" }
                throw e.toMessageSecurityException()
            }
            val fresh = lock.withLock { checkFreshness(decrypted, piv) }
            run?.answered()
            return ResponseVerification.Verified(fresh)
        }

        /**
         * Appendix B.2 step 3: [response] says that the server does not know the context of this request, once it
         * verified with the [r2] in it. The next request goes out in a new one.
         *
         * The stack sends this request again when it is told to with an Echo option (RFC 9175 §2.3), whose value goes
         * to nobody, since it came in another context. That is for a request that was not processed. This server did
         * not, but an earlier run of it may have: whoever is on the path can hold the response to that back, and send a
         * copy of the request after the restart. So a method that may run once only goes again if no server can have
         * processed it.
         */
        private suspend fun beginAgain(
            run: ClientRederivation.Run,
            response: CoapMessage,
            r2: ByteArray,
        ): ResponseVerification {
            val context = binding.context
            val second = binding.inContext(run.association.secondContext(context, r2))
            val (decrypted, _) = OscoreProtection.unprotectResponse(second, response)
            if (decrypted.code != CoapCode.UNAUTHORIZED) {
                throw OscoreException(OscoreError.DECODE_FAILED, "${decrypted.code} with an R2 (RFC 8613 Appendix B.2)")
            }
            lock.withLock {
                if (responses > 0 || usedRequestNonce || notificationNumber >= 0) {
                    throw MessageSecurityException("Second response to a request, with an R2")
                }
                responses++
                usedRequestNonce = true
            }
            val isSentAgain = run.isUseless || method in REPEATABLE
            run.association.lost(context, r2, isSentAgain)
            log.debug { "$peer does not know $context; the next request brings a new one (RFC 8613 Appendix B.2)" }
            if (!isSentAgain) {
                val reason = "the server lost the context, and $method may have been processed"
                return ResponseVerification.Unverified(decrypted, reason)
            }
            return ResponseVerification.Verified(decrypted.toBuilder().options { echo(r2) }.build())
        }

        /** Every request has a Partial IV of its own, so only a body that needs a context waits for this. */
        override suspend fun onExchangeEnded() {
            if (!isSilent) run?.ended(answersBefore, wasWrapped)
            counting.exchange(null)?.ended()
        }

        /**
         * §7.4: one response per request, except for the requests that take several (see [OscoreClient]).
         * Called under [lock] once the response verified, so a forged response changes nothing.
         */
        private fun checkFreshness(decrypted: CoapMessage, piv: ByteArray?): CoapMessage {
            if (decrypted.options.observe != null) return checkNotification(decrypted, piv)
            if (binding.allowsSeveralResponses) {
                admitOneOfSeveral(piv)
            } else if (responses > 0) {
                throw MessageSecurityException("Second response to a request that takes one")
            }
            responses++
            if (piv == null) usedRequestNonce = true
            return decrypted
        }

        /**
         * A response to a request that takes several: at most one reuses the request's nonce, and every other
         * one has a Partial IV that is new in the request's window (RFC 6347 §4.1.2.6).
         */
        private fun admitOneOfSeveral(piv: ByteArray?) {
            if (piv == null) {
                if (usedRequestNonce) throw MessageSecurityException("Second response without a Partial IV")
                return
            }
            if (!window().accept(piv.readUnsigned())) throw MessageSecurityException("Replayed or too old response")
        }

        private fun window(): ReplayWindow =
            responseWindow ?: ReplayWindow(binding.context.replayWindowSize).also { responseWindow = it }

        /**
         * §8.4.2 and §7.4.1: one notification without a Partial IV at most, the oldest (§4.1.3.5.2), then strictly
         * newer ones, as §7.4.1 lets an application require. A registration carrying Inner Q-Block takes the
         * blocks of its freshest notification body in any order instead ([checkBodyNotification]).
         */
        private fun checkNotification(decrypted: CoapMessage, piv: ByteArray?): CoapMessage {
            if (!binding.isObserveRegistration) throw MessageSecurityException("Notification for a request that did not register")
            if (binding.allowsSeveralResponses) return checkBodyNotification(decrypted, piv)
            if (piv == null) {
                takeRequestNonceForNotification(isOldest = notificationNumber < 0)
                return withObserveValue(decrypted, 0)
            }
            val sequence = piv.readUnsigned()
            if (sequence <= notificationNumber) throw MessageSecurityException("Replayed or stale notification")
            notificationNumber = sequence
            return withObserveValue(decrypted, observeValue(sequence))
        }

        /**
         * A notification to a registration that carried Inner Q-Block (RFC 9177 §4.5; see [OscoreClient]): its
         * Partial IV must be new in the request's window (§7.4.1), and one below the Notification Number must
         * belong to the freshest body, whose block holds the Notification Number (§4.1.3.5.2). The Partial IV is
         * recorded as received before freshness is decided, so a stale notification sent again is a replay even
         * once its body became the freshest ("MUST stop processing notifications with a Partial IV that has been
         * previously received", §7.4.1).
         */
        private fun checkBodyNotification(decrypted: CoapMessage, piv: ByteArray?): CoapMessage {
            val body = bodyOf(decrypted)
            val ofFreshestBody = body != null && freshestBody?.contentEquals(body) == true
            if (piv == null) {
                takeRequestNonceForNotification(isOldest = notificationNumber < 0 || ofFreshestBody)
                if (notificationNumber < 0) freshestBody = body
                return withObserveValue(decrypted, 0)
            }
            val sequence = piv.readUnsigned()
            if (!window().accept(sequence)) throw MessageSecurityException("Replayed or stale notification")
            val isNewest = sequence > notificationNumber
            if (!isNewest && !ofFreshestBody) throw MessageSecurityException("Stale notification of an older body")
            if (isNewest) {
                notificationNumber = sequence
                freshestBody = body
            }
            return withObserveValue(decrypted, observeValue(sequence))
        }

        /**
         * The notification without a Partial IV reuses the request's nonce, which serves one response (§8.3 step
         * 3, §7.4.1), and counts as the oldest notification (§4.1.3.5.2): unless [isOldest] says it still can be,
         * a later one came already and it is stale. Either way the nonce counts as received, so the notification
         * is not taken when it comes again.
         */
        private fun takeRequestNonceForNotification(isOldest: Boolean) {
            if (usedRequestNonce) throw MessageSecurityException("Second notification without a Partial IV")
            usedRequestNonce = true
            if (!isOldest) throw MessageSecurityException("Stale notification without a Partial IV")
        }

        /**
         * The ETag of the Q-Block2 body that [message] is a block of (RFC 9177 §4.4), or null for any other message.
         * Only the option's presence counts here: the stack checks its value after this.
         */
        private fun bodyOf(message: CoapMessage): ByteArray? =
            if (CoapOptions.Q_BLOCK2.number in message.options) message.options.etags.singleOrNull() else null

        /**
         * §4.1.3.5.2: the client MAY set Observe from the low three bytes of the Partial IV, so the stack's
         * ordering by Observe value matches OSCORE's ordering by Partial IV. Adding one keeps the notification
         * without a Partial IV (value 0) the oldest, as the RFC requires.
         */
        private fun observeValue(sequence: Long): Long = (sequence + 1) and 0xFFFFFF

        private fun withObserveValue(message: CoapMessage, value: Long): CoapMessage =
            message.toBuilder().options { observe(value) }.build()
    }

    private companion object {
        /** No-Response for 2.xx, 4.xx and 5.xx (RFC 7967 §2.1). */
        const val NO_RESPONSE_AT_ALL = 2 or 8 or 16

        /** The methods that may run twice (RFC 7252 §5.1, RFC 8132 §2). */
        val REPEATABLE = setOf(CoapCode.GET, CoapCode.FETCH, CoapCode.PUT, CoapCode.DELETE, CoapCode.IPATCH)
    }
}

/**
 * The OSCORE server side for the CoAP stack: verifies requests carrying the OSCORE option against the
 * contexts in [contexts] and protects the responses. Each verified request carries its context's
 * [SecurityContext.identity]. Requests without the option are left to the stack (null). On a server with
 * message security its default access policy refuses them, so only the resources the application makes
 * `AccessPolicy.Public` (kcoap-coap's server) serve them (ADR 0008).
 *
 * An observation lasts as long as [contexts] has the context of its registration: once that is removed or replaced, no
 * further notification is protected with it. A request that verified before is still answered.
 *
 * With a [ServerRederivation] it answers a request in a context that is new to the server with the 4.01 of RFC 8613
 * Appendix B.2, which no resource sees ([UnprotectedRequest.challenge]).
 */
@OptIn(ExperimentalAtomicApi::class)
public class OscoreServer(
    private val contexts: SecurityContextRepository,
    loggerFactory: LoggerFactory = LoggerFactory.Global,
) : ServerMessageSecurity {
    private val log = loggerFactory.logger(LogTags.OSCORE).child("server")

    override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
        if (CoapOptions.OSCORE.number !in request.options) return null
        var requestKidContext: ByteArray? = null
        val verified = try {
            val found = OscoreProtection.unprotectRequest(request) { kid, kidContext ->
                requestKidContext = kidContext
                contexts.find(kid, kidContext)
            }
            when (val step = found.binding.context.onVerified?.invoke()) {
                null, ServerRederivation.Step.Accepted -> found
                is ServerRederivation.Step.Known -> OscoreProtection.unprotectRequest(request) { _, _ -> step.context }
                is ServerRederivation.Step.Answer -> {
                    log.debug { "New context for $peer: answering a request with an R2 (RFC 8613 Appendix B.2)" }
                    return UnknownContext(found, step)
                }
            }
        } catch (e: OscoreException) {
            log.debug { "Rejected a request from $peer: ${e.message}" }
            throw e.toMessageSecurityException()
        }
        val decrypted = verified.message
        val challenge = verified.challengeEcho?.let { echo ->
            log.debug { "Challenging $peer to prove freshness for ${verified.binding.context} (RFC 8613 B.1.2)" }
            // Appendix B.1.2: a protected 4.01 containing only the Echo option and no diagnostic payload.
            CoapMessage.response(decrypted, CoapCode.UNAUTHORIZED) { options { echo(echo) } }
        }
        if (challenge == null) log.debug { "Verified ${decrypted.code} from $peer with ${verified.binding.context}" }
        return ServerExchange(decrypted, verified.binding, requestKidContext, challenge)
    }

    private inner class ServerExchange(
        override val message: CoapMessage,
        private val binding: RequestBinding,
        /** The 'kid context' the request carried, if any (RFC 8613 §6.1). */
        private val requestKidContext: ByteArray?,
        override val challenge: CoapMessage?,
    ) : UnprotectedRequest {
        private val lock = Mutex()
        private var responses = 0

        override val identity: SecurityIdentity = binding.context.identity

        /**
         * The first response reuses the request nonce (RFC 8613 §8.3); every later one takes a new Partial IV
         * (§8.3 step 3), as notifications must (§8.3.1) and as the further responses of a Q-Block body do
         * (RFC 9177 §4.3, §4.4: the blocks of a set, 4.08s on the timer), and so does a freshness challenge,
         * whose request may be a replay (Appendix B.1.2).
         *
         * An observation goes on for as long as it likes, and a Q-Block body for minutes, so what follows the first
         * response needs the context to be in force still ([isCurrent]). The stack asks as well, but a decorator may
         * not pass that question on, and the context may go while the message is prepared.
         */
        override suspend fun protectResponse(response: CoapMessage): CoapMessage {
            val first = lock.withLock { responses++ == 0 }
            if (!first && !isCurrent()) {
                throw MessageSecurityException("The security context of the request is gone")
            }
            return try {
                OscoreProtection.protectResponse(binding, response, newPartialIv = !first || challenge != null)
            } catch (e: OscoreException) {
                throw e.toMessageSecurityException()
            }
        }

        /**
         * Whether [contexts] still has this very context: one that replaced it, or was derived again, belongs to
         * another agreement on keys. Two lookups, since either may miss it. The pair the request named is the one a
         * repository is sure to know, and stops naming one context when another of the same Recipient ID comes; the
         * context's own pair may be unknown to a repository whose clients never send their ID Context.
         */
        override suspend fun isCurrent(): Boolean {
            val context = binding.context
            return !context.isGivenUp && (contexts.find(binding.requestKid, requestKidContext) === context ||
                contexts.find(context.recipientId, context.idContext) === context)
        }

        override fun onObservationAdded() = binding.context.observationAdded()

        override fun onObservationRemoved() = binding.context.observationRemoved()
    }

    /**
     * A [request] #1 of Appendix B.2 and the [answer] to it (step 2). Nothing else happens with it, since it may be a
     * recorded one: what the request asks for is done when it comes again as request #2.
     */
    private class UnknownContext(
        private val request: VerifiedRequest,
        private val answer: ServerRederivation.Step.Answer,
    ) : UnprotectedRequest {
        private val isAnswered = AtomicBoolean(false)

        override val message: CoapMessage get() = request.message
        override val identity: SecurityIdentity get() = request.binding.context.identity
        override val challenge: CoapMessage = CoapMessage.response(message, CoapCode.UNAUTHORIZED)

        /** In the second context, with the nonce of the request, which only the first response may use (§8.3 step 3). */
        override suspend fun protectResponse(response: CoapMessage): CoapMessage {
            if (isAnswered.exchange(true)) {
                throw MessageSecurityException("This request takes one response (RFC 8613 Appendix B.2)")
            }
            return try {
                val binding = request.binding.inContext(answer.second)
                OscoreProtection.protectResponse(binding, response, newPartialIv = false, Rederivation.wrap(answer.r2))
            } catch (e: OscoreException) {
                throw e.toMessageSecurityException()
            }
        }

        override suspend fun isCurrent(): Boolean = false

        override fun onObservationAdded() {}

        override fun onObservationRemoved() {}
    }
}
