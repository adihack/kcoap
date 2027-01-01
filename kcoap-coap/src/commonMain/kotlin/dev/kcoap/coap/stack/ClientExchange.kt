package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.common.toHex
import dev.kcoap.log.Logger
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.time.Duration
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ChannelResult
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.SelectClause1

/**
 * One request on the wire and the responses it gets, matched by peer [Endpoint] and token
 * (RFC 7252 §5.3.2, §9.1.2), and on a connection only on the [link] it went on (RFC 8323 §3.3). How the
 * request's delivery ends comes from the link as a [DeliveryOutcome]: an ACK, perhaps with the response
 * piggybacked, a Reset or a timeout over datagrams, or a failure on any link, such as a closed connection.
 * Its [mode] says how responses are handed on: [ResponseMode.Single] ends the exchange with the first one,
 * [ResponseMode.Unwanted] without waiting for one, [ResponseMode.Overheard] when nobody listens any longer,
 * [ResponseMode.Stream] keeps it open for every notification of an observation (RFC 7641 §3.2), and
 * [ResponseMode.Inbox] reports responses and outcomes to the inbox of a Q-Block body, which may get several responses on
 * one token (RFC 9177 §4.3, §4.4).
 *
 * Every response is [inspect]ed before the endpoint answers it at the messaging layer: verified by the
 * [ProtectedRequest] of the request, here between the messaging layer and the layers above, where RFC 8613
 * Figure 1 places OSCORE, and then checked for critical options the caller does not recognize or could not
 * read ([unrecognizedCritical]). A response that fails verification is dropped (RFC 8613 §8.4 step 8) and does not end
 * the exchange, but is counted and reported as [EndpointEvent.ResponseRejected]: when no response verifies, the
 * [responseTimeout] carries the last such failure as its cause. So is one that comes before the request
 * is protected. One with an unrecognized critical option is rejected and ends the exchange with
 * [CoapException.Reason.BAD_RESPONSE].
 *
 * A response the security layer hands on as [ResponseVerification.Unverified], an error without message
 * security (RFC 8613 §8.2), is never handed on as a response, so nothing above acts on it (ADR 0008): it ends
 * a [ResponseMode.Single] exchange, and a [ResponseMode.Stream] one that has no verified response yet, with
 * [CoapException.Reason.UNVERIFIED_RESPONSE]; an observation that has its verified registration response drops
 * it; an inbox exchange reports it as [ExchangeEvent.Unverified] for the Q-Block layer to decide.
 *
 * A protected response that a proxy cut into blocks is put together before it is verified ([reassemble]).
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ClientExchange(
    private val endpoint: CoapEndpoint,
    /** The link the request goes on; on a connection, only responses on that connection match it. */
    val link: PeerLink,
    val token: ByteArray,
    val mode: ResponseMode,
    /** Which critical options the caller processes in a response; any other one rejects it ([unrecognizedCritical]). */
    private val isRecognized: (Int) -> Boolean,
    /** Whether message security is about to protect the request, which [install] says it did. */
    awaitsProtection: Boolean,
    private val log: Logger,
) : DeliveryOwner {
    val peer: Endpoint = link.peer
    val key: ExchangeKey = ExchangeKey(peer, token.toHex())

    /** The request as sent, after protection. */
    var request: CoapMessage? = null

    /** The Echo value the request went out with, the application's or one of [BoundEcho]. */
    var sentEcho: ByteArray? = null

    /** What stands between a response and this exchange. */
    private sealed interface Protection {
        /**
         * The request is still being protected, so it was not sent and no response can answer it. One may come all the
         * same: a deregistration takes over a token already on the wire (RFC 7641 §3.6), and tokens on DTLS and TLS
         * count from zero (RFC 9175 §4.2), so the next one is known in advance. Nothing could verify it yet, and it
         * must not pass for one that needs no verification (ADR 0008), so it is dropped.
         */
        data object Pending : Protection

        /** [request] verifies every response; null when the request goes without message security. */
        class Installed(val request: ProtectedRequest?) : Protection
    }

    @Volatile
    private var protection: Protection = if (awaitsProtection) Protection.Pending else Protection.Installed(null)

    /** The protection of the request, or null without message security, and while it [awaits][install] it. */
    val protectedRequest: ProtectedRequest? get() = (protection as? Protection.Installed)?.request

    /** The Echo value of [response], which this exchange handed on, for requests over the same security association. */
    fun echoOf(response: CoapMessage): BoundEcho? =
        response.options.echo?.let { BoundEcho(it, link, protectedRequest.scope, request?.proxyTarget.orEmpty()) }

    /** The request is protected by [protected], or goes unprotected on purpose when null; called before it is sent. */
    fun install(protected: ProtectedRequest?) {
        protection = Protection.Installed(protected)
    }

    /**
     * How the request goes out on a datagram link, until it is answered or settled; set under the link's lock.
     * Null on a connection, where it is written and done.
     */
    @Volatile
    var delivery: Delivery? = null

    /** Set once by [CoapEndpoint.forget], under its lock. */
    var isForgotten: Boolean = false

    /** Whether it has the place that [CoapEndpoint] keeps for a request of message security; under its lock. */
    var hasReservedPlace: Boolean = false

    @Volatile
    var isOpen: Boolean = true
        private set

    /** Whether a verified response was handed on: from then on a [ResponseMode.Stream] exchange drops unverified ones. */
    @Volatile
    private var hasVerifiedResponse = false

    /** Whether the request got an ACK without an answer in it (RFC 7252 §5.2.2): that comes in a message of its own. */
    @Volatile
    var awaitsSeparateResponse = false
        private set

    /** How many responses failed verification and were dropped (RFC 8613 §8.4), for [responseTimeout]. */
    private val droppedResponses = AtomicInt(0)

    /** The last of [droppedResponses], with when it came, which [responseTimeout] gives as cause. */
    @Volatile
    private var lastDropped: Dropped? = null

    private class Dropped(val error: Exception, val at: Duration)

    /** Where [ResponseMode.Single] and [ResponseMode.Stream] hand on responses; an inbox exchange has none. */
    private val responses: Channel<CoapMessage>? = when (mode) {
        ResponseMode.Single, ResponseMode.Unwanted, is ResponseMode.Overheard -> Channel(Channel.CONFLATED)
        is ResponseMode.Stream -> Channel(OBSERVATION_BUFFER, BufferOverflow.DROP_OLDEST)
        is ResponseMode.Inbox -> null
    }

    override val hearsOfSending: Boolean get() = mode == ResponseMode.Unwanted || mode is ResponseMode.Overheard

    override suspend fun onOutcome(delivery: Delivery, outcome: DeliveryOutcome) {
        when (outcome) {
            is DeliveryOutcome.Delivered -> {
                val piggybacked = outcome.piggybacked
                if (piggybacked == null) awaitsSeparateResponse = true
                when {
                    piggybacked != null -> onResponse(piggybacked)
                    mode is ResponseMode.Inbox && isOpen -> report(mode.inbox, ExchangeEvent.Acknowledged(this))
                }
                // Also after a piggybacked response that failed verification: the ACK says that the request arrived.
                if (mode == ResponseMode.Unwanted) finish()
            }
            DeliveryOutcome.Sent -> if (mode is ResponseMode.Overheard) mode.wentOut.complete(Unit) else finish()
            DeliveryOutcome.Rejected -> endUnanswered(
                delivery,
                CoapException("Request rejected with RST by $peer", CoapException.Reason.RESET),
                ExchangeEvent.Reset(this),
            )
            DeliveryOutcome.TimedOut -> endUnanswered(
                delivery,
                CoapException("No ACK from $peer after MAX_RETRANSMIT retransmissions", CoapException.Reason.TRANSMISSION_TIMEOUT),
                ExchangeEvent.TimedOut(this),
            )
            DeliveryOutcome.Released -> Unit
            is DeliveryOutcome.Failed -> if (!outlivesItsRequest) fail(outcome.cause)
        }
    }

    /**
     * Ends the exchange for what became of its request, but not when a Confirmable one was only sent again for its ACK
     * ([awaitsBlock]): a response said already that it arrived, and more of them may come.
     */
    private suspend fun endUnanswered(delivery: Delivery, cause: CoapException, event: ExchangeEvent) {
        if (outlivesItsRequest) return
        if (!hasVerifiedResponse || !delivery.isConfirmable) end(cause, event)
    }

    private val outlivesItsRequest: Boolean get() = (mode as? ResponseMode.Stream)?.outlivesItsRequest == true

    /** Whether the request is a registration on the token of an earlier one ([ResponseMode.Stream.renews]). */
    val renews: Boolean get() = (mode as? ResponseMode.Stream)?.renews == true

    /** What [inspect] found, which decides how the endpoint answers the response at the messaging layer. */
    sealed interface Inspection {
        /**
         * Verified, or the answer to a request sent without message security, with every critical option
         * recognized: the endpoint acknowledges a Confirmable one, then hands it on with [accept]; a
         * Non-confirmable one that was not taken counts as lost.
         */
        class Accepted(val response: CoapMessage) : Inspection

        /** Verified, with a critical option the caller does not recognize or cannot read: reject it, then [refuse] it. */
        class Rejected(val cause: CoapException) : Inspection

        /**
         * The security layer handed it on unverified ([ResponseVerification.Unverified]): the endpoint acknowledges
         * a Confirmable one, as it does an [Accepted] one, then hands it on with [acceptUnverified], which acts on
         * nothing in it.
         */
        class Unverified(val response: CoapMessage, val reason: String) : Inspection

        /**
         * It failed verification (RFC 8613 §8.4), or the security layer failed on it: it is dropped, and the
         * exchange goes on. It is still acknowledged: the ACK says only that the message arrived, and a Reset
         * would cancel an observation, which RFC 8613 §8.4.2 says an error in one notification does not do.
         */
        data object Dropped : Inspection

        /**
         * It is the first of several outer blocks (RFC 8613 §8.4.1), so there is nothing to verify yet: the endpoint
         * acknowledges a Confirmable one, and [reassemble] fetches the others.
         */
        class Fragment(val first: CoapMessage) : Inspection
    }

    /**
     * Verifies [outer] and checks its critical options (RFC 7252 §5.4.1), without handing it on, so the
     * endpoint decides between an ACK and a Reset only after both.
     */
    suspend fun inspect(outer: CoapMessage): Inspection {
        val security = when (val current = protection) {
            Protection.Pending -> return drop(MessageSecurityException("It came before its request was protected"))
            is Protection.Installed -> current.request
        }
        if (security != null && OuterBlockResponse.startsWith(outer)) return Inspection.Fragment(outer)
        val inner = if (security == null) {
            outer
        } else {
            val verification = try {
                security.unprotectResponse(outer)
            } catch (e: MessageSecurityException) {
                return drop(e)
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                log.error(e) { "The security layer failed on a response, which counts as unverified" }
                return drop(e)
            }
            when (verification) {
                is ResponseVerification.Verified -> verification.message
                is ResponseVerification.Unverified -> {
                    val detail = "${verification.message.code}: ${verification.reason}"
                    endpoint.report(EndpointEvent.ResponseRejected(peer, EndpointEvent.ResponseRejected.Reason.UNVERIFIED, detail))
                    return Inspection.Unverified(verification.message, verification.reason)
                }
            }
        }
        val unrecognized = inner.options.unrecognizedCritical(isRecognized)
        if (unrecognized.isNotEmpty()) {
            val numbers = unrecognized.joinToString { it.number.toString() }
            // Not logged here: the Reset or the drop that follows logs it once, with this message.
            val message = "Response with unrecognized critical options $numbers"
            return Inspection.Rejected(CoapException(message, CoapException.Reason.BAD_RESPONSE))
        }
        return Inspection.Accepted(inner)
    }

    /**
     * Counts and reports a response that could not be verified, for [error]: a [MessageSecurityException], or what the
     * security layer threw instead of one, which says no more about the response, so the exchange goes on as well.
     */
    private fun drop(error: Exception): Inspection {
        droppedResponses.incrementAndFetch()
        lastDropped = Dropped(error, endpoint.now())
        // A peer's input, expected in RFC 8613 §8.4: logged once, at DEBUG and without a stack trace.
        if (error is MessageSecurityException) log.debug { "Dropped a response that failed verification: ${error.message}" }
        val reason = EndpointEvent.ResponseRejected.Reason.VERIFICATION_FAILED
        endpoint.report(EndpointEvent.ResponseRejected(peer, reason, error.message))
        return Inspection.Dropped
    }

    /**
     * A response with nothing to answer at the messaging layer: piggybacked in an ACK, which cannot be
     * rejected (RFC 7252 §5.4.1 rejects the response only), or on a connection (RFC 8323).
     */
    suspend fun onResponse(outer: CoapMessage) {
        when (val inspection = inspect(outer)) {
            is Inspection.Accepted -> accept(inspection.response)
            is Inspection.Rejected -> refuse(inspection.cause)
            is Inspection.Unverified -> acceptUnverified(inspection.response, inspection.reason)
            is Inspection.Fragment -> reassemble(inspection.first)
            Inspection.Dropped -> Unit
        }
    }

    /** Fetches the other blocks of a response that came in outer blocks; null while none is under way. */
    private val reassembly = AtomicReference<Job?>(null)

    /**
     * Fetches the rest of an [Inspection.Fragment] in the background, then takes the whole as if it had come in one
     * message ([onResponse]). When that fails, the response counts as one that did not verify. One at a time: a server
     * sends the next notification only when it no longer needs the last one, so a newer first block replaces the older.
     *
     * The request stops being retransmitted, as with any separate response (RFC 7252 §5.2.2). That nobody verified this one
     * yields nothing a forged ACK would not.
     */
    suspend fun reassemble(first: CoapMessage) {
        val sent = request ?: return
        settleRequest()
        val job = endpoint.scope.launch(CoroutineName("coap-outer-blocks"), CoroutineStart.LAZY) {
            var whole: CoapMessage? = null
            var failure: Exception? = null
            try {
                whole = OuterBlockResponse(endpoint, this@ClientExchange, sent, endpoint.config.maxUnfragmentedSize)
                    .complete(first)
            } catch (thrown: Throwable) {
                failure = failureOf(thrown)
            }
            // From here on closing the exchange, which taking the response does, must not cancel this coroutine.
            if (!reassembly.compareAndSet(coroutineContext.job, null)) return@launch
            if (whole != null) {
                onResponse(whole)
            } else {
                drop(MessageSecurityException("Incomplete response: ${failure?.message}", cause = failure))
            }
        }
        reassembly.exchange(job)?.cancel()
        // Closed before this or after it, one of the two sees the other.
        if (isOpen) job.start() else cancelReassembly()
    }

    private fun cancelReassembly() {
        reassembly.exchange(null)?.cancel()
    }

    /**
     * Hands on an [Inspection.Accepted] response. A separate response also ends the request's
     * retransmission (RFC 7252 §5.2.2: it serves as an acknowledgement) and frees a Non-confirmable request's
     * NSTART slot; one that failed verification does neither. Nor does a block that is not the first of its body
     * ([awaitsBlock]).
     *
     * An inbox exchange queues it in the room [reservation] holds, which the endpoint took before verifying a
     * Confirmable response ([ExchangeInbox.tryReserve]); the caller releases a reservation this did not use.
     * Returns false only when the [ExchangeInbox] of an inbox exchange had no room for it, so it was not taken,
     * which an unused [reservation] rules out: only a Non-confirmable response, for which the endpoint reserves
     * nothing, can be refused, and it counts as lost. The endpoint acknowledges a Confirmable one before calling
     * this ([CoapEndpoint.onResponse]), since its room is reserved or its exchange takes every response; one with
     * no room was left unacknowledged before it got here. True otherwise, also when the exchange is closed and
     * drops it.
     */
    suspend fun accept(response: CoapMessage, reservation: ExchangeInbox.Reservation? = null): Boolean {
        val isOlder = isOlderNotification(response)
        if (isOlder && mode == ResponseMode.Single) return true
        if (!isOlder && !awaitsBlock(response)) settleRequest()
        if (!isOpen) return true
        log.debug { "Response ${response.code}" }
        // Of an older registration, which says nothing about this one: it still fails when nobody acknowledges it.
        if (!isOlder || !renews) hasVerifiedResponse = true
        when (mode) {
            ResponseMode.Single, ResponseMode.Unwanted, is ResponseMode.Overheard -> {
                close()
                responses?.trySend(response)
                responses?.close()
            }
            is ResponseMode.Stream -> responses?.trySend(response)
            is ResponseMode.Inbox -> return report(mode.inbox, ExchangeEvent.Response(this, response), reservation)
        }
        return true
    }

    /**
     * Takes an [Inspection.Unverified] response without acting on it (ADR 0008). An observation that has its
     * verified registration response drops it: a server sends no unprotected notifications, and an error of
     * OSCORE belongs to the verification of a request (RFC 8613 §8.2), so it ends neither the observation nor
     * reaches its collectors. An exchange still waiting for its response ends with
     * [CoapException.Reason.UNVERIFIED_RESPONSE], which carries it, and so stops retransmitting its request;
     * the caller then gets a distinct failure instead of waiting for its timeout. An inbox exchange reports it.
     *
     * An inbox exchange queues it in the room [reservation] holds, and returns false only when its [ExchangeInbox]
     * had no room for it, as [accept] does.
     */
    suspend fun acceptUnverified(response: CoapMessage, reason: String, reservation: ExchangeInbox.Reservation? = null): Boolean {
        if (!isOpen) return true
        when {
            mode is ResponseMode.Inbox -> return report(mode.inbox, ExchangeEvent.Unverified(this, response), reservation)
            mode is ResponseMode.Stream && hasVerifiedResponse ->
                log.debug { "Dropped an unverified ${response.code} to an observation: $reason" }
            else -> {
                log.debug { "Unverified ${response.code} to a protected request: $reason" }
                settleRequest()
                fail(unverified(response, reason))
            }
        }
        return true
    }

    /**
     * Whether the ACK of the request, which has not come yet, may carry a block that [response] is not. A server answers
     * with the first block it was asked for in the ACK and sends the next ones at once (RFC 9177 §4.4), so that one of
     * them may come first. Then the ACK is still awaited, and the request sent again for it if it was lost, which the
     * server answers with the same ACK (RFC 7252 §4.5). Otherwise the client would miss that block, and could ask for it
     * only after MAX_TRANSMIT_SPAN. §4.2 only allows giving up on an ACK because it is of no more use.
     */
    private fun awaitsBlock(response: CoapMessage): Boolean {
        val block = response.options.qBlock2 ?: return false
        return mode is ResponseMode.Inbox && block.number != 0L && delivery?.isConfirmable == true
    }

    /**
     * Whether [response] is a notification that was on its way when this exchange, a deregistration or a registration sent
     * again, took over the token of the observation (RFC 7641 §3.3.1, §3.6). It is no answer to a request that is still
     * queued or not acknowledged, which has to go on, or the server keeps the observer until its next notification, or
     * never learns the client's new address. A [ResponseMode.Stream] hands it on all the same: there the observation goes
     * on ([dev.kcoap.coap.client.ClientObservation.deregisterWith]).
     */
    private fun isOlderNotification(response: CoapMessage): Boolean {
        val tookOver = renews || request?.options?.observe == 1L
        return tookOver && CoapOptions.OBSERVE.number in response.options && delivery?.isDone == false
    }

    /** Ends the exchange after an [Inspection.Rejected] response. */
    suspend fun refuse(cause: CoapException) {
        settleRequest()
        fail(cause)
    }

    private suspend fun settleRequest() {
        delivery?.takeIf { !it.isDone }?.let { link.settle(it) }
    }

    /**
     * The failure of this exchange when no response it could take came within [timeout]:
     * [CoapException.Reason.RESPONSE_TIMEOUT], with the last response that failed verification as cause.
     */
    fun responseTimeout(timeout: Duration): CoapException =
        responseTimeout("No response from $peer within $timeout", listOf(this))

    /** The next response; throws [CoapException] when the exchange failed. Not for an inbox exchange. */
    suspend fun awaitResponse(): CoapMessage = channel().receive()

    /** The next response, or the failure that closed the exchange. Not for an inbox exchange. */
    suspend fun receiveCatching(): ChannelResult<CoapMessage> = channel().receiveCatching()

    /** Like [receiveCatching], for a `select`. Not for an inbox exchange. */
    val onReceiveCatching: SelectClause1<ChannelResult<CoapMessage>> get() = channel().onReceiveCatching

    /** A response that came already, or the failure that closed the exchange; a failed result when there is none yet. */
    fun tryReceive(): ChannelResult<CoapMessage> = channel().tryReceive()

    private fun channel(): Channel<CoapMessage> =
        checkNotNull(responses) { "An exchange in inbox mode reports to its inbox: $this" }

    /** Ends the exchange with [cause]; an inbox exchange reports [ExchangeEvent.Failed]. */
    suspend fun fail(cause: CoapException) {
        end(cause, ExchangeEvent.Failed(this, cause))
    }

    private suspend fun end(cause: CoapException, event: ExchangeEvent) {
        if (!isOpen) return
        log.debug { "Exchange ended: ${cause.message}" }
        close()
        when (mode) {
            is ResponseMode.Inbox -> report(mode.inbox, event)
            else -> responses?.close(cause)
        }
    }

    /**
     * Ends an exchange whose response nobody wants, or no longer. Its delivery stays with the link, so that a
     * Non-confirmable request holds its NSTART slot for as long as PROBING_RATE asks, though nobody waits for it (RFC
     * 7252 §4.7).
     */
    suspend fun finish() {
        if (!isOpen) return
        close()
        responses?.close()
    }

    /** Queues [event] in [inbox], in the room [reservation] holds if any; false when it did not fit and was not taken. */
    private fun report(inbox: ExchangeInbox, event: ExchangeEvent, reservation: ExchangeInbox.Reservation? = null): Boolean {
        val queued = inbox.offer(event, reservation)
        if (!queued) log.debug { "The body's inbox is full; $event was not taken" }
        return queued
    }

    /** Stops the exchange: forgets the token and stops retransmitting the request. Reports nothing. */
    suspend fun cancel() {
        if (!isOpen) return
        close()
        responses?.close()
        delivery?.let { link.settle(it) }
    }

    private suspend fun close() {
        isOpen = false
        cancelReassembly()
        endpoint.forget(this)
    }

    override fun toString(): String = "ClientExchange($peer, token=${key.token}, mode=$mode)"

    companion object {
        /**
         * [CoapException.Reason.RESPONSE_TIMEOUT] with [message], for a request or a body whose [exchanges] got no
         * response they could take. When responses to them failed verification and were dropped (RFC 8613 §8.4),
         * the message says how many, and the cause is the last of them, so a caller can tell a stale or wrong
         * security context from a silent peer.
         */
        fun responseTimeout(message: String, exchanges: Collection<ClientExchange>): CoapException {
            val dropped = exchanges.sumOf { it.droppedResponses.load() }
            val last = exchanges.mapNotNull { it.lastDropped }.maxByOrNull { it.at }
            if (dropped == 0 || last == null) return CoapException(message, CoapException.Reason.RESPONSE_TIMEOUT)
            val count = if (dropped == 1) "1 response failed verification and was" else "$dropped responses failed verification and were"
            return CoapException(
                "$message; $count dropped (RFC 8613 §8.4), the last: ${last.error.message}",
                CoapException.Reason.RESPONSE_TIMEOUT,
                last.error,
            )
        }

        /** The failure of a request whose only answer was [response], unverified for [reason]. */
        fun unverified(response: CoapMessage, reason: String): CoapException = CoapException(
            "Unverified ${response.code} to a protected request: $reason",
            CoapException.Reason.UNVERIFIED_RESPONSE,
            response = CoapResponse.from(response),
        )

        /** Notifications waiting for a slow collector; the oldest are dropped (RFC 7641 §3.3.1 allows skipping states). */
        private const val OBSERVATION_BUFFER = 64

        /** The critical options of a client that does Block-wise transfers (RFC 7959): Block1 and Block2. */
        val BLOCKWISE_OPTIONS: Set<Int> = setOf(CoapOptions.BLOCK1.number, CoapOptions.BLOCK2.number)
    }
}

/** What responses are matched by: the peer, compared by [Endpoint] equality, and the token. */
internal data class ExchangeKey(val peer: Endpoint, val token: String)
