package dev.kcoap.coap.security

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.transport.Endpoint
import kotlin.coroutines.cancellation.CancellationException

/**
 * Message-level (object) security between the request/response layer and the messaging layer, where
 * RFC 8613 Figure 1 places OSCORE. Block-wise transfer and Observe sit above it, so they work on
 * protected exchanges unchanged; retransmission and deduplication sit below it and handle the
 * protected bytes.
 *
 * kcoap-oscore implements these interfaces. EDHOC + OSCORE (RFC 9668) decorates them.
 *
 * The CoAP stack assigns the token and Message ID before protecting a request, and keeps them: OSCORE
 * does not protect either, and responses are matched by token.
 *
 * **Concurrency and cancellation.** The stack calls every method here and on [ProtectedRequest],
 * [ServerMessageSecurity] and [UnprotectedRequest] from many coroutines at once, on any dispatcher: one
 * per request, one per notification, and the receive loops. Implementations must be safe for that, as
 * kcoap-oscore is with a `Mutex` for the sender and one for the recipient state of each security context.
 * Any call may be cancelled, when its request is cancelled, its server stops or its endpoint closes, and a
 * cancelled call must leave replay and sequence-number state consistent: a sequence number it took stays
 * used and is never handed out again (RFC 8613 §7.2.1), and a replay window either accepted the message or
 * is unchanged.
 *
 * **Implementing it.** A member has a default only where forgetting it is safe. Without the two `cacheScope`s nothing is
 * cached, and the collectors of a resource share one observation as they do without message security. Everything else is
 * abstract, so that a decorator, for an audit log or metrics, cannot leave out what the layer it wraps relies on, such as
 * [UnprotectedRequest.challenge]. The shortest correct decorator is
 * `object : UnprotectedRequest by verified { override ... }`.
 *
 * **Errors.** The operations list [MessageSecurityException] and `CancellationException` in `@Throws`: the
 * overrides, kcoap-oscore's OSCORE protection and verification among them, inherit that list, which Kotlin/Native
 * requires to stay the same down the hierarchy. [MessageSecurityException] is a signal between the layers, not a
 * `KcoapException`: the CoAP stack translates it at its boundary, into `CoapException.Reason.SECURITY` on the
 * client and an error response on the server.
 */
public interface ClientMessageSecurity {
    /**
     * Protects [request] for [peer], or returns null to send it unprotected.
     *
     * [maxMessageSize] is the size in bytes, header, token and options included, of the largest message the link to
     * [peer] carries unfragmented (the datagram size, RFC 7252 §4.6, or the peer's Max-Message-Size, RFC 8323 §5.3.1).
     * A layer that sends something of its own along with the request needs it, as EDHOC + OSCORE does (RFC 9668 §3.2.2
     * step 3.1); any other leaves it aside, and a decorator passes it on.
     *
     * Null is plaintext on the wire, so an implementation returns it only where its configuration says so
     * explicitly, such as the EDHOC resource or an opt-in like kcoap-oscore's `allowUnprotected`. One that is
     * meant to protect [peer] and cannot, because no context or protection is installed for it, throws
     * [MessageSecurityException] instead, which fails the request before anything is sent (ADR 0008).
     * kcoap-coap's client takes null only for a call that sent nothing protected yet: it fails one whose earlier
     * blocks were.
     *
     * kcoap-coap's client reports any exception from here, this one or another, as a `CoapException` with
     * reason `SECURITY` and the exception as cause, so an implementation may let the failures of what it calls,
     * such as a sequence-number store, pass.
     *
     * That client cancels a call that takes longer than its `requestTimeout`. Requests that the call itself sends
     * through a `CoapClient`, for a handshake for example, have that long each and do not count; anything else does,
     * such as waiting until another call has done the handshake.
     *
     * @throws MessageSecurityException when the request must be protected and cannot be.
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest?

    /**
     * Brings [peer] whatever it needs before it can verify a Q-Block body (RFC 9177), whose messages do not wait for
     * each other. [request] is the whole request, before it is split into blocks.
     *
     * kcoap-coap's client calls it before a body of several blocks, whose later ones may reach the peer before it has
     * processed the first, and before a Non-confirmable body takes the peer's NSTART slot (§7.2). As long as the body
     * holds that slot, no other request goes to [peer], so [protectRequest] must not wait for one then.
     *
     * A layer that sends something along with its first request, as EDHOC + OSCORE does (RFC 9668 §3.2), sends that on
     * its own here, or waits for the request under way with it. Any other does nothing and returns true. A decorator
     * passes the call on: without it, the peer rejects such a body until another request has brought what is missing.
     *
     * With [mayWait] false, it neither sends a request nor waits for one, and only says whether the body can go. The
     * client asks that once the body has its slot: the protection may be another one than when it began to wait. On false
     * it gives the slot back and calls again with [mayWait] true.
     *
     * @return whether [peer] can verify the body now; with [mayWait] true, false makes the client call again.
     * Its failures and time limits are those of [protectRequest].
     *
     * @throws MessageSecurityException when the body cannot be protected so that [peer] verifies it. kcoap-coap's
     *   client then sends the request with RFC 7959, whose first message can bring what the others need, and
     *   [protectRequest] says for each of them whether it can go.
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean): Boolean

    /**
     * The scope [request] to [peer] would be protected in now, which names the security context without giving anything
     * of it away: [CacheScope.Unprotected] where [protectRequest] would return null, and null, the default, for a layer
     * that names none. kcoap-coap's client asks before [protectRequest], and only
     *
     * - with a response cache (`CoapClientConfig.responseCache`), once per GET and FETCH, to look for a response before
     *   anything is sent. With null the response does not come from the cache and does not go into it.
     * - with an Echo value for the request, which may go only over the security association it came from (RFC 9175
     *   §2.3). With null the value goes no further than the request, and the blocks of its body, that the server asked
     *   it for. So a layer that may replace a context during an upload should name its contexts.
     * - for each collector of an observation: collectors of one resource share a registration (RFC 7641 §3.1) only within a
     *   scope. With null the client cannot tell contexts apart, so a collector also joins a registration made under an
     *   earlier one: it gets what that context may see, or nothing if the server dropped it.
     * - for each later request of a call, to keep all of them in one context ([ProtectedRequest.protectInSameContext]), and
     *   when one of them fails for want of it. With null a call whose context the server dropped does not begin again.
     *
     * It must change nothing, send nothing and take no sequence number. An exception counts as null, and
     * [protectRequest] says then what is wrong. A decorator passes it on, and one that chooses between layers asks the
     * one [protectRequest] would choose: a wrong scope here hands one context's responses to another. What the cache
     * stores it files under [ProtectedRequest.cacheScope], an Echo value goes out only if that is the same, and a
     * registration is joined by those who would go out in the scope that it went out in.
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = null
}

/** A request on its way out, with what is needed to read the answers to it. */
public interface ProtectedRequest {
    /** The message to send in place of the original request. */
    public val message: CoapMessage

    /**
     * The scope this request was protected in ([ClientMessageSecurity.cacheScope]), or null, the default, for a layer
     * that names none. A decorator passes it on.
     */
    public val cacheScope: CacheScope? get() = null

    /**
     * Protects [request], which belongs to this one, in the same context as this one, whichever context
     * [ClientMessageSecurity.protectRequest] would choose for it now. [maxMessageSize] is as there. kcoap-coap's client does
     * so once a new handshake may have replaced that:
     *
     * - The later blocks of a call go so, with Q-Block as well: the server keeps the first ones of an upload for the
     *   identity that sent them (ADR 0008), and what two identities see must not become one body.
     * - It asks for the rest of a large notification so (RFC 7959 §2.6, RFC 9177 §4.4): the new context may see something
     *   else, which is not for those who collect what the old one sees.
     * - It ends the observation so (RFC 7641 §3.6): the server takes the end only from the identity that registered it
     *   (ADR 0008), and on a connection, which has no Reset (RFC 8323 §7.4), it would notify until that closes.
     *
     * Null when the layer has only one context, or cannot use this one for another request. That does not send the
     * request unprotected: it goes through [ClientMessageSecurity.protectRequest] then. If that names another [cacheScope],
     * a call begins again with its first block, or fails, and an observation that needs the rest of a notification fails.
     * A decorator passes the call on: without it a change of the context does that to every call and observation under way.
     *
     * @throws MessageSecurityException when the request cannot be protected in that context any more.
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int): ProtectedRequest?

    /**
     * Verifies and decrypts a response to this request, and says whether it verified. Called once per response,
     * so also for every Observe notification and for every response of a Q-Block body (RFC 9177 §4.3, §4.4) when
     * `QBlockClientConfig.withMessageSecurity` lets protected requests use Q-Block, possibly from different
     * coroutines (see [ClientMessageSecurity]).
     *
     * The stack acts only on [ResponseVerification.Verified]: an Echo retry, a block-wise or Q-Block step, a
     * Q-Block capability, an Observe registration or its end. A [ResponseVerification.Unverified] response, an
     * error that came without message security (RFC 8613 §8.2), ends a request that has no verified response
     * yet with `CoapException.Reason.UNVERIFIED_RESPONSE` and is dropped by an established observation, so a
     * party on the path cannot make the client send a request again, which would run a non-idempotent request
     * twice under a fresh Partial IV. Only a block-wise body whose context this client replaced meanwhile begins again
     * after one, where that cannot run such a request twice.
     *
     * Ordering and replay protection of the notifications of a protected observation are this layer's job
     * (RFC 8613 §4.1.3.5.2, §7.4.1): the stack does not order them again, so what this returns as verified must
     * be fresher than every notification before it or, for a registration carrying Q-Block, a block of the
     * freshest notification body, whose blocks may arrive in any order (RFC 9177 §4.5). kcoap-oscore's
     * `OscoreClient` does both.
     *
     * @throws MessageSecurityException when the response is to be dropped: a protected response that does not
     *   verify, a replay, or an unprotected response that is not an error (RFC 8613 §8.4). Any other exception
     *   drops it as well, an expired `withTimeout` of this layer included, but is logged as a fault on this side.
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun unprotectResponse(response: CoapMessage): ResponseVerification

    /**
     * The exchange of this request ended, so [unprotectResponse] gets no further response: it was answered, it
     * failed or timed out, its caller was cancelled, or it was never sent. The stack calls it whatever ended the
     * exchange, also when the caller is cancelled, which does not interrupt it; a second call must change nothing.
     * It is for a layer whose other requests wait for the answer to this one, as EDHOC + OSCORE's do (RFC 9668
     * §3.2.1), and a Q-Block body while two sides derive new keys (RFC 8613 Appendix B.2); any other does nothing. A
     * decorator passes the call on: without it those requests wait until the layer gives up on this one, after
     * MAX_TRANSMIT_WAIT (93 s). An exception is logged and changes nothing.
     */
    public suspend fun onExchangeEnded()
}

public interface ServerMessageSecurity {
    /**
     * Verifies and decrypts [request] from [peer]. Returns null when the request does not use this kind
     * of protection, so the stack processes it as a plain request, which only resources whose `AccessPolicy`
     * (kcoap-coap's server) permits it reach (with message security configured, the default policy refuses it,
     * ADR 0008).
     *
     * A request it has verified once must not verify again, or a copy of it could take effect twice: when the
     * stack needs the room, it remembers a verified request only while its client may send it again
     * (MAX_TRANSMIT_SPAN after the answer), not for all of EXCHANGE_LIFETIME (RFC 7252 §4.5, §4.8.2).
     *
     * @throws MessageSecurityException when the request is protected but invalid, or a replay; the stack answers with
     *   [MessageSecurityException.responseCode], unprotected, as RFC 8613 §8.2 requires.
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest?
}

/** A verified request, and the way to protect the answers to it. */
public interface UnprotectedRequest {
    /** The inner request, as the resource sees it. */
    public val message: CoapMessage

    /**
     * Who sent it, for authorization (kcoap-coap's `AccessPolicy`). Requests of one security context
     * should give equal identities: the server keys block-wise state and Observe registrations by it.
     */
    public val identity: SecurityIdentity

    /**
     * A response the security layer requires instead of processing the request, such as OSCORE's
     * freshness challenge after a reboot (RFC 8613 Appendix B.1.2: a protected 4.01 with Echo) and the 4.01 that
     * begins a new context (Appendix B.2), or null to process the request. When it is set, the stack does not pass the
     * request to a resource; it sends [protectResponse] of this message, with the type and Message ID it would give any
     * response. It may hand the layer a copy of the request later, so a layer that sets this records nothing of the
     * request that would make it answer the copy differently.
     *
     * A decorator passes it on. One that answers null instead has the request processed, which may be a recorded one
     * that somebody sends again after a restart.
     */
    public val challenge: CoapMessage?

    /**
     * Protects a response to this request. The stack keeps this object for an observation and calls it
     * for every notification, and for a Q-Block body (`QBlockServerConfig.withMessageSecurity`) for every block,
     * 2.31 and 4.08 it sends in answer to the request (RFC 9177 §4.3, §4.4), from the coroutine of each, so
     * calls may overlap (see [ClientMessageSecurity]).
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun protectResponse(response: CoapMessage): CoapMessage

    /**
     * Whether the security context that verified this request is still in force. The stack asks before it prepares a
     * notification for an observation this request registered, and after [protectResponse] failed for one. When it is
     * not, the observation ends and nothing more is sent for it, not even an error, which would need the withdrawn
     * context (RFC 8613 §8.3). An exception ends the observation too. The stack also asks after
     * [protectResponse] failed for a block of a Q-Block body, whose rest stops then.
     *
     * An implementation whose contexts can be withdrawn also refuses in [protectResponse], for every response after the
     * first, for a context that goes while the notification is prepared or the body is under way. One whose contexts
     * cannot be answers true. A decorator passes the call on.
     */
    @Throws(MessageSecurityException::class, CancellationException::class)
    public suspend fun isCurrent(): Boolean

    /**
     * The server added an observation that this request registered; [onObservationRemoved] follows once for each call,
     * whatever ends the observation. A layer with a bounded store of contexts keeps this request's context until then,
     * since its client may be silent for as long as it observes. The two come from different coroutines, so that of an
     * observation that ends at once may come first: count them. Must return quickly and not throw; an exception is
     * logged and changes nothing. A decorator passes both calls on; a layer without such a store does nothing.
     */
    public fun onObservationAdded()

    /** An observation announced by [onObservationAdded] ended. */
    public fun onObservationRemoved()
}

/**
 * The authenticated identity behind a protected request, such as an OSCORE recipient or the peer credential
 * of the EDHOC session that established the context. Compared with `equals`.
 */
public interface SecurityIdentity {
    /** A short human-readable form for logs, never containing keys. */
    public val description: String
}

/**
 * A message that message security could not protect or verify.
 *
 * On the server side, from [ServerMessageSecurity.unprotectRequest], it describes the error response, which is
 * sent unprotected with Max-Age 0 (RFC 8613 §8.2): [responseCode], and as payload either [errorPayload] with
 * [contentFormat] (an EDHOC error message in RFC 9668 §3.3.1, for example) or the [diagnostic] text.
 *
 * On the client side the response fields are unused. From [ClientMessageSecurity.protectRequest] it says that a
 * request that must be protected cannot be, and kcoap-coap's client fails the request with a `CoapException` of
 * reason `SECURITY` with this as cause; from [ProtectedRequest.unprotectResponse] it drops the response.
 */
public class MessageSecurityException(
    message: String,
    public val responseCode: CoapCode = CoapCode.BAD_REQUEST,
    public val diagnostic: String? = null,
    cause: Throwable? = null,
    errorPayload: ByteArray? = null,
    public val contentFormat: Int? = null,
) : Exception(message, cause) {
    private val payloadBytes = errorPayload?.copyOf()

    /** A structured error body to send instead of [diagnostic], or null. */
    public val errorPayload: ByteArray? get() = payloadBytes?.copyOf()
}
