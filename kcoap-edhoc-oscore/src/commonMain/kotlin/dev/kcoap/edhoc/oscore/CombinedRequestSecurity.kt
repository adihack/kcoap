package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.outsideSendLimit
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.common.asException
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The client side of the EDHOC + OSCORE request (RFC 9668 §3.2): the first request protected with the new OSCORE
 * context also carries EDHOC message_3, saving a round trip. Later requests are plain OSCORE.
 *
 * The server has the context only once it processed message_3, so message_3 is kept until a verified response shows
 * that it did:
 *
 * - **One at a time.** While a request with message_3 waits for its answer, the other requests wait in
 *   [protectRequest] (§3.2.1: a client SHOULD NOT have simultaneous combined requests). They go on as soon as it is
 *   answered, or when it ends without a verified response: it failed, timed out or was cancelled. So the first
 *   request is best a short one. A request that is never reported as ended
 *   ([ProtectedRequest.onExchangeEnded]) holds the others for MAX_TRANSMIT_WAIT (93 s, RFC 7252 §4.8.2) at most.
 * - **When it does not fit.** A combined request larger than the link carries in one message is not sent (§3.2.2
 *   step 3.1). The handshake sends message_3 alone to the EDHOC resource, as in the sequential flow, and then the
 *   request as plain OSCORE. The first Block1 block may carry message_3, a later one never does (step 2.1).
 * - **A Non-confirmable request does not carry it** either: message_3 goes ahead of it alone. EDHOC leaves message
 *   loss to its transport (RFC 9528 §3.4), and nobody would notice the loss of such a request before its timeout,
 *   when the server has given up on the session.
 * - **When the first try got no verified response**, nobody knows whether message_3 arrived. The next request
 *   sends it alone first. If the server answers that with EDHOC error code 1, it has no session waiting, so it
 *   either completed the session the first time or lost it: message_3 is dropped, and the request goes as
 *   plain OSCORE, once. If the server has no context either, its OSCORE error says so, and the application
 *   runs EDHOC again.
 *
 * [oscore] protects requests with the context derived from the session; [message3] is the Initiator's message_3.
 * [EdhocClientHandshake.runCombined] makes one that can send message_3 alone. One made with this constructor cannot:
 * it attaches message_3 to the next request again instead, until a response verifies or a repeated one is answered
 * with EDHOC error code 1, and fails a request that does not fit with it, so that a smaller one can go first.
 * So does either for a Non-confirmable request with Q-Block (RFC 9177 §7.2), whose body holds the NSTART slot that
 * message_3 on its own would wait for, and for the probe of a client in [dev.kcoap.coap.client.QBlockMode.PROBE].
 */
public class CombinedRequestSecurity internal constructor(
    private val oscore: ClientMessageSecurity,
    message3: ByteArray,
    loggerFactory: LoggerFactory,
    /** The Uri-Path that [sendAlone] posts to. */
    private val edhocPath: String?,
    private val sendAlone: (suspend (message3: ByteArray) -> CoapResponse)?,
) : ClientMessageSecurity {
    public constructor(oscore: ClientMessageSecurity, message3: ByteArray) :
        this(oscore, message3, LoggerFactory.Global, edhocPath = null, sendAlone = null)

    private val log = loggerFactory.logger(LogTags.EDHOC).child("client")
    private val lock = Mutex()

    /** message_3 until the server is known to have processed it, or not to wait for it any more. */
    private var pendingMessage3: ByteArray? = message3.copyOf()

    /** The one request under way with message_3, or message_3 under way alone. */
    private var attempt: Attempt? = null

    /** Whether an attempt left before the current one, so the server may have processed message_3 already. */
    private var mayHaveArrived = false

    /**
     * One try to bring [message3] to the server. [ended] completes when it is over: with null when the requests that
     * waited for it look again how things stand, or with the failure they share.
     */
    private class Attempt(val message3: ByteArray, val isRepeat: Boolean) {
        val ended = CompletableDeferred<Exception?>()
    }

    /** Whether the server is not known to have processed message_3 yet, so a request may still have to bring it. */
    public suspend fun isMessage3Pending(): Boolean = lock.withLock { pendingMessage3 != null }

    /** The scope of [oscore]'s context, whether message_3 goes along with the request or not. */
    override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = oscore.cacheScope(request, peer)

    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint): ProtectedRequest? =
        protectRequest(request, peer, DEFAULT_MAX_MESSAGE_SIZE)

    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest? {
        // message_3 on its own way, when the client protects every path (PeerSecurity without this one in its
        // unprotectedPaths). It is EDHOC's own message, and would wait below for the request that waits for it.
        if (edhocPath != null && request.options.path == edhocPath && isMessage3Pending()) return null
        val mayCarry = isFirstBlock(request)
        val usesQBlock = usesQBlock(request)
        val isConfirmable = request.type != CoapMessageType.NON
        val isProbe = isQBlockProbe(request)
        val sendAlone = sendAlone.takeUnless { usesQBlock && !isConfirmable || isProbe }
        // A later block that cannot let message_3 go ahead. Its body's first block carried it, or let it go ahead, and
        // a Q-Block body sends the others before the first is answered.
        if (!mayCarry && (sendAlone == null || usesQBlock)) return oscore.protectRequest(request, peer, maxMessageSize)
        val attempt = awaitTurn(mayWait = !isProbe) ?: return oscore.protectRequest(request, peer, maxMessageSize)
        try {
            val protected = oscore.protectRequest(request, peer, maxMessageSize)
            if (protected == null) {
                end(attempt)
                return null
            }
            if (mayCarry && (sendAlone == null || (isConfirmable && !attempt.isRepeat))) {
                val combined = combine(protected.message, attempt.message3)
                if (encodedSize(combined, peer) <= maxMessageSize) {
                    markSent()
                    return Combined(protected, combined, attempt)
                }
                log.debug { "message_3 of ${attempt.message3.size} bytes does not fit a request to $peer" }
            }
            if (sendAlone == null) {
                throw MessageSecurityException(
                    "The request and EDHOC message_3 exceed the $maxMessageSize bytes of one message; " +
                        "send a smaller or, with Q-Block, a Confirmable request first",
                )
            }
            sendAlone(attempt, sendAlone)
            return protected
        } catch (e: Throwable) {
            withContext(NonCancellable) { end(attempt) }
            throw e
        }
    }

    /**
     * Waits until no other request is under way with message_3. Returns the attempt that this caller has to make, or
     * null when message_3 needs none any more.
     *
     * @throws MessageSecurityException when there is one and the caller must not wait for it ([mayWait]).
     */
    private suspend fun awaitTurn(mayWait: Boolean): Attempt? {
        while (true) {
            val current = lock.withLock {
                val message3 = pendingMessage3 ?: return null
                attempt ?: return Attempt(message3, isRepeat = mayHaveArrived).also { attempt = it }
            }
            if (!mayWait) throw MessageSecurityException("Another request is under way with EDHOC message_3")
            // The request under way has its own time limits; the caller's time to go out starts when that one is over.
            val isOver = outsideSendLimit {
                withTimeoutOrNull(MAX_HOLD) {
                    current.ended.await()?.let { throw it }
                    true
                }
            }
            if (isOver == null) end(current)
        }
    }

    private suspend fun markSent() = lock.withLock { mayHaveArrived = true }

    /** [attempt] is over and settled nothing: the next request tries, unless those that waited fail with [failure]. */
    private suspend fun end(attempt: Attempt, failure: Exception? = null) {
        lock.withLock { if (this.attempt === attempt) this.attempt = null }
        attempt.ended.complete(failure)
    }

    /** message_3 is not needed any more, as [attempt] found out: all requests go as plain OSCORE from now on. */
    private suspend fun settle(attempt: Attempt) = withContext(NonCancellable) {
        val current = lock.withLock {
            pendingMessage3 = null
            this@CombinedRequestSecurity.attempt.also { this@CombinedRequestSecurity.attempt = null }
        }
        attempt.ended.complete(null)
        current?.ended?.complete(null)
    }

    /**
     * The sequential flow (RFC 9668 §3.2.2 step 3.1): `C_R, message_3` to the EDHOC resource, on its own. When that
     * fails, so do the requests that waited for it, rather than each trying in turn while the server is silent. A
     * cancelled caller says nothing about the server, nor does a bound of this side, so then the next one tries.
     */
    private suspend fun sendAlone(attempt: Attempt, send: suspend (ByteArray) -> CoapResponse) {
        markSent()
        try {
            checkAnswer(attempt, outsideSendLimit { send(attempt.message3) })
        } catch (thrown: Throwable) {
            if (thrown is CancellationException && !currentCoroutineContext().isActive) throw thrown
            val e = thrown.asException()
            if (e is CoapException && e.reason == CoapException.Reason.IDENTIFIERS_EXHAUSTED) throw e
            end(attempt, e)
            throw e
        }
        settle(attempt)
    }

    /** Returns when the server has processed message_3, now or earlier, or waits for it no longer. */
    private fun checkAnswer(attempt: Attempt, response: CoapResponse) {
        if (!isEdhocError(response)) {
            if (!response.code.isSuccess) throw EdhocTransferException("Unexpected ${response.code} after message_3", response)
        } else {
            val error = EdhocError.decode(response.payload)
            if (!attempt.isRepeat || error.code != EdhocError.UNSPECIFIED_ERROR) throw EdhocPeerErrorException(error)
            log.debug { "The server has no session for message_3 any more: $error" }
        }
    }

    private inner class Combined(
        private val protected: ProtectedRequest,
        override val message: CoapMessage,
        private val attempt: Attempt,
    ) : ProtectedRequest {
        override val cacheScope: CacheScope? get() = protected.cacheScope

        override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
            val verification = protected.unprotectResponse(response)
            when (verification) {
                is ResponseVerification.Verified -> settle(attempt)
                // Not authenticated, so the stack repeats nothing (ADR 0008); the next request goes without message_3.
                is ResponseVerification.Unverified -> if (attempt.isRepeat && isNoSession(verification.message)) settle(attempt)
            }
            return verification
        }

        override suspend fun onExchangeEnded(): Unit = withContext(NonCancellable) {
            end(attempt)
            protected.onExchangeEnded()
        }
    }

    private companion object {
        /** RFC 7252 §4.6: the message size to assume when nothing is known about the link. */
        const val DEFAULT_MAX_MESSAGE_SIZE = 1152

        /**
         * After this long the server has given up on the session as well (`EdhocServer(pendingSessionLifetime)`), so a
         * request that nobody reported as ended holds the others no longer.
         */
        val MAX_HOLD = TransmissionParameters.Default.maxTransmitWait

        /** RFC 9668 §3.2.2 step 2.1: only a request without Block1, or its first block, may carry message_3. */
        fun isFirstBlock(request: CoapMessage): Boolean =
            (request.options.block1?.number ?: 0L) == 0L && (request.options.qBlock1?.number ?: 0L) == 0L

        fun usesQBlock(request: CoapMessage): Boolean =
            CoapOptions.Q_BLOCK1.number in request.options || CoapOptions.Q_BLOCK2.number in request.options

        /**
         * Whether [request] is the probe of a client in [dev.kcoap.coap.client.QBlockMode.PROBE]. The client's other
         * requests wait for its answer, message_3 on its own among them, so the probe must not wait for those. The
         * client goes on without Q-Block when it is refused.
         */
        fun isQBlockProbe(request: CoapMessage): Boolean =
            request.code == CoapCode.GET && request.options.qBlock2 == BlockOption(0, false, 0)

        /** RFC 9668 §3.2.1 steps 3 to 5: COMB_PAYLOAD = EDHOC_MSG_3 | OSCORE_PAYLOAD, plus the empty EDHOC option. */
        fun combine(protected: CoapMessage, message3: ByteArray): CoapMessage = protected.toBuilder().apply {
            payload = message3 + payload
            options { edhoc() }
        }.build()

        /** The bytes of [message] in the framing of the link to [peer]. */
        fun encodedSize(message: CoapMessage, peer: Endpoint): Int = when (peer) {
            is Endpoint.Tcp -> ReliableMessageCodec.Tcp
            is Endpoint.WebSocket -> ReliableMessageCodec.WebSocket
            is Endpoint.Udp, is Endpoint.Secure, is Endpoint.Opaque -> UdpMessageCodec
        }.encode(message).size

        fun isNoSession(response: CoapMessage): Boolean {
            val answer = CoapResponse.from(response)
            if (!isEdhocError(answer)) return false
            return try {
                EdhocError.decode(answer.payload).code == EdhocError.UNSPECIFIED_ERROR
            } catch (_: EdhocException) {
                false
            }
        }
    }
}
