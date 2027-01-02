package dev.kcoap.coap.client

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.BodySource
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.asBodySource
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.stack.BodyLease
import dev.kcoap.coap.stack.BoundEcho
import dev.kcoap.coap.stack.BodyMode
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.LinkCapabilities
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.ClientExchange
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.ExchangeEvent
import dev.kcoap.coap.stack.ExchangeInbox
import dev.kcoap.coap.stack.MessageLimits
import dev.kcoap.coap.stack.MissingBlocks
import dev.kcoap.coap.stack.Pacing
import dev.kcoap.coap.stack.QBlock1Sender
import dev.kcoap.coap.stack.QBlock2Receiver
import dev.kcoap.coap.stack.QBlockAction
import dev.kcoap.coap.stack.QBlockCapabilities
import dev.kcoap.coap.stack.QBlockCheck
import dev.kcoap.coap.stack.QBlockTiming
import dev.kcoap.coap.stack.ResponseMode
import dev.kcoap.log.LogTags
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.fetchAndIncrement
import kotlin.time.Duration
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/**
 * The client side of Q-Block (RFC 9177): it decides whether a request goes with Q-Block or with RFC 7959, and
 * drives the sans-IO cores ([QBlock1Sender] for request bodies, [QBlock2Receiver] for response bodies) over
 * the endpoint's exchanges, timers and body lease. The Q-Block rules are the cores'; this class turns their
 * actions into messages and their deadlines into waits.
 *
 * **Choosing the mechanism** (§4.1). RFC 7959 ([BlockwiseClient]) carries the request when Q-Block is off,
 * when the peer is on a reliable transport and [QBlockClientConfig.onReliableTransports] is off, when message
 * security is configured and [QBlockClientConfig.withMessageSecurity] is off (several responses to one
 * request fall outside OSCORE's single-response model, RFC 8613 §7.4), when the request carries No-Response
 * (its combination with Q-Block1 is undefined), Observe (outside [observe]), or a Block or Q-Block option of
 * its own, and when [QBlockSupport] does not know the peer to support Q-Block. Observations follow the same
 * rules, under message security too.
 *
 * **Requests.** A body that does not fit one message, or is larger than [CoapClientConfig.preferredBlockSize], goes in
 * Q-Block1 blocks of one size for the whole body, each a new request on a new token with Size1, the body's
 * Request-Tag (a 4-byte counter with a random start, never reused while the client lives, §4.3) and the
 * request's other options. Every other request carries Q-Block2 0/M=1 with the proposed block size, which
 * tells the server that the client takes a Q-Block2 body (§4.1, §4.4). Bodies follow the request's message
 * type (§7): Non-confirmable bodies hold one [BodyLease] for their whole life (§7.2), Confirmable ones take a
 * slot per message (§7.1). Before the lease, and before an upload, message security gets the server ready for them
 * ([CoapClient.prepareBody]); a Confirmable request of one message needs no such thing.
 *
 * **Responses.** Every request of a body reports to one [ExchangeInbox], so a response counts on whichever
 * token of the body it comes (§4.3, §4.4). A Q-Block2 body, also one that answers an upload (§4.7), is
 * assembled by [QBlock2Receiver]; its Continues and requests for missing blocks repeat the request's method
 * and options without Observe, ETag, payload (a FETCH or GET keeps its payload unless it was uploaded with Q-Block1)
 * or Q-Block1, with the Request-Tag of the upload. Tokens are kept until the body ends, except those the
 * cores release and, for a long download, the oldest of [MAX_OPEN_FOLLOW_UPS] follow-ups; the requests for a
 * notification body go when that body is delivered, given up or superseded, except the one whose answer starts
 * its replacement, which goes with that body, since the rest of it comes on its token. On a reliable
 * transport nothing is asked for again (Appendix B), so the inbox there has room for every block of the
 * largest body ([ExchangeInbox.forReliableBody]) and never drops one.
 *
 * **Fallback.** A 4.02 or a Reset that answers a body before anything else did shows a server that does not take
 * Q-Block after all; such a request was not processed (RFC 7252 §5.4.1), so it is sent again with RFC 7959 ([send]
 * returns null), and [QBlockSupport.rejected] is told. A protected POST or PATCH is not sent again for a Reset, which
 * anyone can send, but fails with [CoapException.Reason.RESET]. Anything else counts first: a 2.31, a 4.08 or a block
 * shows that the server took Q-Block, so a later 4.02 rejected some other option and is the answer. A 4.01 with Echo
 * (RFC 9175 §2.3) does not count. Nor does an Empty ACK by itself, which a server that answers separately sends before
 * its 4.02 (RFC 7252 §5.2.2). After Empty ACKs alone a 4.02 rejects Q-Block when it answers the request acknowledged
 * first, or comes while blocks are still unsent; one to a later block once all are sent is the answer, since a server
 * that rejects Q-Block had said so to the first. A body that message security cannot get the server ready for goes with
 * RFC 7959 as well: its messages wait for each other, so that the first one can bring what the others need, and message
 * security decides on each of them whether it is sent (ADR 0008).
 *
 * **Echo.** A 4.01 with Echo to the request of a download, or to a Continue or a request for missing blocks,
 * has that request sent again once with the Echo value, which every later message of the body carries too. An upload
 * whose resource asks itself starts over with the value once ([QBlock1Sender]).
 *
 * **Unverified answers.** Under message security, everything above happens for verified responses only. An
 * error that came without message security ([ExchangeEvent.Unverified], RFC 8613 §8.2) steers nothing: a body
 * ends with [CoapException.Reason.UNVERIFIED_RESPONSE], and an established observation ignores it (ADR 0008).
 *
 * **Bodies in pieces.** A [BodySource] is read block by block as the blocks go out. [download] gives the application the
 * blocks of the response in order, and does nothing while it is busy with one: what comes meanwhile waits in the
 * [ExchangeInbox], and what does not fit there is lost to a Non-confirmable body, which asks for it again, and not
 * acknowledged to a Confirmable one. Nor does the body keep its lease for that long, so that the application may send other
 * requests; the requests for more blocks take one of their own. Not on a reliable transport, where nothing holds the
 * server back (Appendix B): there RFC 7959 does.
 *
 * **Silence.** A Non-confirmable download whose request gets no response at all is sent again on the
 * NON_RECEIVE_TIMEOUT ladder, at most NON_MAX_RETRANSMIT times, if its method may be repeated (GET, FETCH,
 * PUT, DELETE, iPATCH); POST and PATCH, or the end of the ladder, fail with
 * [CoapException.Reason.RESPONSE_TIMEOUT]. The request sent again with Echo starts that ladder anew. A
 * Non-confirmable body that never got a response forgets the peer's capability and leaves its lease to
 * expire, so the next body waits as PROBING_RATE asks (§7.2). Otherwise a body that hears nothing for
 * [CoapClient.requestTimeout] fails the same way.
 *
 * **Observe** ([observe]; RFC 7641, §4.5). A registration goes as a download, or for a FETCH body that needs
 * blocks as an upload with Observe on every block. The first response with Observe on a request of the
 * registration (not a follow-up) names the observation's token: the original request's, the one sent again
 * with Echo, or the upload block that completed the body, which the server answers on (Figure 14). Once that
 * body is whole the observation is established: every other token is forgotten and the lease given back.
 * From then on each notification body is assembled by a [QBlock2Receiver] of its own, whose mode follows the
 * message type of its blocks, and delivered once. A block with a new ETag starts a new body only if it is
 * fresher than every body before it ([Observer.isFresh], RFC 7641 §3.4), which supersedes the body in
 * progress, as a fresher notification of one message does; blocks of bodies delivered, given up or stale are
 * ignored. On a protected exchange the security layer orders the notifications instead (RFC 8613
 * §4.1.3.5.2): kcoap-oscore takes the blocks of the freshest body in any order and drops those of older ones,
 * and every block carries its own Partial IV, so the Observe values it derives differ within a body. A block without Observe continues the body of its ETag (libcoap leaves Observe out after a
 * Continue) but starts a body only in answer to a request of the client's own. The Continues and requests for
 * missing blocks of a Non-confirmable notification body hold one lease until the body is delivered or given up
 * (§7.2), and their tokens are released with it; a body given up only waits for the next notification.
 * Follow-ups of a registration uploaded in Q-Block1 carry the upload's Request-Tag and no payload (§4.7),
 * whether its 2.05 came in one block or several. A response without Q-Block2 and without Observe, or an error,
 * ends the observation (RFC 7641 §3.2).
 */
@OptIn(ExperimentalAtomicApi::class)
internal class QBlockClient(private val client: CoapClient) {
    private val config = client.config.qBlock
    private val endpoint = client.endpoint
    private val timing = QBlockTiming(endpoint.parameters)
    private val log = endpoint.config.loggerFactory.logger(LogTags.COAP_CLIENT)

    /** Which servers support Q-Block. */
    val support = QBlockSupport(client, config, log)

    /** The next Request-Tag, as an unsigned 4-byte counter that starts at a random value (RFC 9177 §4.3). */
    private val nextTag = AtomicInt(endpoint.config.random.nextInt())

    /** What a [ClientObservation] learns from an observation whose bodies come in Q-Block2 ([observe]). */
    interface Observer {
        /**
         * Whether a notification with Observe [value], the first block of a new body, is fresher than every one
         * before it (RFC 7641 §3.4); the blocks of a stale body are ignored. [isProtected] when it came on an
         * exchange that message security protects, which orders notifications itself (RFC 8613 §4.1.3.5.2).
         */
        suspend fun isFresh(value: Long, isProtected: Boolean): Boolean

        /**
         * A request with Observe 0 went out on [token], protected by [protection], null without message security. From
         * now on the server may have the client as an observer under it, answered or not (RFC 7641 §4.1). The last one
         * counts: a server that got all blocks of an upload in order registers the one that completed the body.
         */
        suspend fun onRegistering(token: ByteArray, protection: ProtectedRequest?)

        /**
         * The registration was answered with a notification on [token], which the observation keeps (RFC 7641
         * §3.1). [protection] protected the request on it, null without message security. [forgets] when the
         * observation ends by forgetting that token rather than deregistering: a registration uploaded with Q-Block1,
         * whose body sent again would need a new Request-Tag (RFC 9175 §3.4).
         */
        fun onEstablished(token: ByteArray, protection: ProtectedRequest?, forgets: Boolean)

        /** A whole notification: one per body (RFC 9177 §4.5). */
        suspend fun onNotification(response: CoapResponse)
    }

    /**
     * Observes with [registration], a GET or FETCH carrying Observe 0 (RFC 7641 §3.1), with Q-Block for its
     * bodies (RFC 9177 §4.5) where [send] would use Q-Block. Notifications go to [observer]. Returns the response
     * that ended the observation, one without Observe or an error (RFC 7641 §3.2); or null when RFC 7959 must
     * carry the observation instead: Q-Block does not apply, or the server rejected Q-Block before processing the
     * registration, or answered it with Block2 (its token is forgotten, so its next notification gets a Reset, RFC 7641
     * §3.6; where there is no Reset the caller registers again on it, [Observer.onRegistering]). Runs until then;
     * cancelling the caller forgets every token.
     *
     * @throws CoapException when the registration gets no response, or the observation fails.
     */
    suspend fun observe(peer: Endpoint, registration: CoapMessage, confirmable: Boolean, observer: Observer): CoapResponse? {
        val capabilities = endpoint.capabilities(peer)
        rfc7959Reason(registration, capabilities, isObservation = true)?.let { reason ->
            client.loggerFor(peer, registration).debug { "RFC 7959 for the observation: $reason" }
            return null
        }
        val isProtected = client.config.security != null
        if (support.capability(peer, isProtected) != QBlockCapabilities.Capability.SUPPORTED) return null
        val limits = client.limits(peer)
        val transfer = Transfer(peer, registration, confirmable, capabilities, limits, isProtected, observer = observer)
        return when (val outcome = transfer.run()) {
            is Outcome.Done -> outcome.response
            is Outcome.Fallback -> {
                support.rejected(peer, isProtected, outcome.reason, outcome.isVerified)
                null
            }
            is Outcome.Rfc7959, Outcome.NotReady -> null
        }
    }

    /**
     * Sends [request], with [body] in place of its payload if not null, with Q-Block and returns its whole response, or
     * returns null when RFC 7959 must carry it: Q-Block does not apply to it or to [peer], or the peer rejected it without
     * processing it.
     */
    suspend fun send(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        body: BodySource? = null,
    ): CoapResponse? {
        val transfer = transfer(peer, request, confirmable, body) ?: return null
        return when (val outcome = transfer.run()) {
            is Outcome.Done -> outcome.response
            is Outcome.Fallback -> {
                support.rejected(peer, transfer.isProtected, outcome.reason, outcome.isVerified)
                null
            }
            // The server answered with Block2: its other blocks are fetched with RFC 7959 only.
            is Outcome.Rfc7959 -> client.blockwise.complete(
                peer, outcome.followUps, outcome.first, confirmable, isWhole = outcome.isWhole,
            )
            Outcome.NotReady -> null
        }
    }

    /** What the application made of a response ([download]), which may be null. */
    class Received<R>(val value: R)

    /**
     * Sends [request], a GET or FETCH, with Q-Block and has [receive] take the body of the response in pieces, or returns
     * null when RFC 7959 must carry it, as with [send]. Every request of it goes out under [call], null without message
     * security.
     */
    suspend fun <R> download(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        call: ProtectedCall?,
        receive: suspend (StreamedResponse) -> R,
    ): Received<R>? {
        if (!endpoint.capabilities(peer).hasMessageTypes) return null
        suspend fun <T> inCall(action: suspend () -> T): T =
            if (call == null) action() else withContext(call) { action() }
        val transfer = inCall { transfer(peer, request, confirmable, isStreamed = true) } ?: return null
        try {
            val response = when (val outcome = inCall { transfer.begin() }) {
                null -> {
                    val head = transfer.head
                    val options = StreamedResponse.withoutBlockOptions(head.options)
                    StreamedResponse(head.code, options, transfer.size, client.config.maxResponseBodySize) { give ->
                        inCall { transfer.next(give) }
                    }
                }
                is Outcome.Done -> whole(outcome.response)
                is Outcome.Fallback -> {
                    support.rejected(peer, transfer.isProtected, outcome.reason, outcome.isVerified)
                    return null
                }
                is Outcome.Rfc7959 -> {
                    val begun = BlockwiseClient.Begun(outcome.followUps, outcome.first, outcome.isWhole)
                    return Received(client.blockwise.receive(peer, begun, confirmable, call, receive))
                }
                Outcome.NotReady -> return null
            }
            try {
                return Received(receive(response))
            } finally {
                response.close()
            }
        } finally {
            withContext(NonCancellable) { transfer.end() }
        }
    }

    /** [response], which came in one message, for who takes its body in pieces: in one. */
    private fun whole(response: CoapResponse): StreamedResponse {
        var rest: ByteArray? = response.payload.takeIf { it.isNotEmpty() }
        val size = response.payloadSize.toLong()
        return StreamedResponse(response.code, response.options, size, client.config.maxResponseBodySize) { give ->
            rest?.let(give)
            rest = null
        }
    }

    /** The transfer that carries [request] with Q-Block, or null when RFC 7959 must ([send]). */
    private suspend fun transfer(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        body: BodySource? = null,
        isStreamed: Boolean = false,
    ): Transfer? {
        val capabilities = endpoint.capabilities(peer)
        rfc7959Reason(request, capabilities)?.let { reason ->
            client.loggerFor(peer, request).debug { "RFC 7959 for ${request.code}: $reason" }
            return null
        }
        val isProtected = client.config.security != null
        if (support.capability(peer, isProtected) != QBlockCapabilities.Capability.SUPPORTED) return null
        return Transfer(peer, request, confirmable, capabilities, client.limits(peer), isProtected, body, isStreamed)
    }

    /**
     * Why [request] goes with RFC 7959 whatever the peer supports, or null when Q-Block may carry it. Only an
     * [isObservation] registration, which [observe] sends, carries Observe with Q-Block.
     */
    private fun rfc7959Reason(request: CoapMessage, capabilities: LinkCapabilities, isObservation: Boolean = false): String? {
        val options = request.options
        return when {
            !capabilities.hasMessageTypes && !config.onReliableTransports -> "Q-Block is off on reliable transports"
            // OSCORE takes one response per request (RFC 8613 §7.4) unless the application opts in.
            client.config.security != null && !config.withMessageSecurity -> "Q-Block with message security is off"
            options.noResponse != null -> "the request carries No-Response"
            options.observe != null && !isObservation -> "the request carries Observe"
            OWN_BLOCK_OPTIONS.any { it in options } -> "the request carries block options of its own"
            else -> null
        }
    }

    private fun nextRequestTag(): ByteArray {
        val value = nextTag.fetchAndIncrement()
        return ByteArray(4) { (value ushr (24 - 8 * it)).toByte() }
    }

    /** How a [Transfer] ended, when it did not fail. */
    private sealed interface Outcome {
        class Done(val response: CoapResponse) : Outcome

        /**
         * The peer rejected Q-Block before processing the request; it is sent again with RFC 7959. Not [isVerified] when
         * message security protects the request but not what rejected it, a Reset ([QBlockSupport.rejected]).
         */
        class Fallback(val reason: String, val isVerified: Boolean) : Outcome

        /**
         * The peer answered with a Block2 body: [first] block, then RFC 7959 follow-ups based on [followUps], which is
         * not [isWhole] when it lacks a body that was uploaded in blocks.
         */
        class Rfc7959(val first: CoapMessage, val followUps: CoapMessage, val isWhole: Boolean) : Outcome

        /** Message security cannot get the peer ready for a body: nothing was sent, the request goes with RFC 7959. */
        data object NotReady : Outcome
    }

    /**
     * A request of a body: its exchange, the upload's sequence number for a block, the generation of the
     * upload, the Echo value the server had asked for by then ([echo]), and for a Continue or a request for missing
     * blocks its Q-Block2 options ([blocks]) and whether it repeats one that a 4.01 with Echo answered ([isEchoRetry]).
     */
    private class Sent(
        val exchange: ClientExchange,
        val sequence: Int?,
        val generation: Int,
        val echo: BoundEcho?,
        val sentAt: Duration,
        val blocks: List<BlockOption>? = null,
        val isEchoRetry: Boolean = false,
    ) {
        /** Whether this is the request itself, or a copy of it, and not a part of its body or a request for blocks. */
        val isOriginal: Boolean get() = sequence == null && blocks == null

        /** How long the first response to it took, once there is one. */
        var answerTime: Duration? = null

        /** Whether message security protects the request, and so verifies and orders what answers it. */
        val isProtected: Boolean get() = exchange.protectedRequest != null
    }

    /**
     * One request and its body or bodies, from the first message to the end: an upload (Q-Block1), a
     * download (Q-Block2), or an upload whose response is a download (§4.7). Runs in the caller's coroutine;
     * not thread safe. A download [isStreamed] runs in parts instead: [begin], [next] for each piece, and [end].
     */
    private inner class Transfer(
        private val peer: Endpoint,
        private val request: CoapMessage,
        private val confirmable: Boolean,
        /** What the link to [peer] does: a body follows the request's message type only where it has types. */
        private val capabilities: LinkCapabilities,
        private val limits: MessageLimits,
        val isProtected: Boolean,
        /** Where the body of the request is read from, which is larger than a block; null for the payload of [request]. */
        source: BodySource? = null,
        private val isStreamed: Boolean = false,
        /** The observation the request registers, which every body goes to ([observe]); null for a request. */
        private val observer: Observer? = null,
    ) {
        private val mode = BodyMode.of(if (confirmable) CoapMessageType.CON else CoapMessageType.NON, capabilities)
        private val method = request.code
        private val inbox = if (mode == BodyMode.RELIABLE) {
            ExchangeInbox.forReliableBody(endpoint.parameters, client.config.maxResponseBodySize)
        } else {
            ExchangeInbox.forBody(endpoint.parameters)
        }
        private val logger = client.loggerFor(peer, request)
        private var lease: BodyLease? = null

        /** Whether the lease is left to expire: a Non-confirmable body that got no response at all (§7.2). */
        private var keepsLease = false

        /** The requests of the body, by token. */
        private val sent = LinkedHashMap<String, Sent>()

        /** Continues and requests for missing blocks, oldest first. */
        private val followUps = ArrayDeque<ClientExchange>()

        /** The Echo value a 4.01 asked for (RFC 9175 §2.3), sent on every later message over the same association. */
        private var echo: BoundEcho? = null

        /**
         * Whether the server answered any request of the body: a response other than a 4.01 with Echo, or an
         * Empty ACK. Until then a 4.02 or a Reset rejects Q-Block, and a Non-confirmable download is sent again.
         */
        private var answered = false

        /** The request acknowledged first, while Empty ACKs are all that [answered] stands for ([isRejection]). */
        private var acknowledged: String? = null
        private var lastActivity = endpoint.now()

        // Upload (Q-Block1).
        private val body = source ?: request.payload.asBodySource()

        /** Whether the request may go whole, as one whose body is not read from a source does when it fits. */
        private val mayGoWhole = source == null
        private val base = request.toBuilder().apply {
            payload = ByteArray(0)
            options { remove(CoapOptions.REQUEST_TAG.number) }
        }.build()
        private var sender: QBlock1Sender? = null
        private var generation = 0

        /** Whether the upload may still start over in smaller blocks, and with an Echo value: once each. */
        private var mayShrink = true
        private var maySendAgain = true
        private var requestTag = ByteArray(0)

        /** Whether follow-ups say all the request does: not when its body was uploaded with Q-Block1 (§4.7). */
        private val carriesBody: Boolean get() = requestTag.isEmpty()
        private val sequences = HashMap<Int, String>()

        // Download (Q-Block2).
        private var receiver: QBlock2Receiver? = null
        private var followUpBase: CoapMessage = request
        private var sizeExponent = 6
        private var hasBlock = false

        /**
         * For a download alone: the request itself, how often it was sent again, for want of an answer and with an
         * Echo value, and when it was last sent.
         */
        private var original: CoapMessage? = null
        private var originalResends = 0
        private var originalEchoes = 0
        private var originalSentAt = Duration.ZERO

        private var outcome: Outcome? = null

        // Observation (RFC 7641; RFC 9177 §4.5).
        /** The token, and Observe value, of the first response with Observe to a request of the registration. */
        private var registrationToken: String? = null
        private var registrationObserve: Long? = null

        /** Whether the registration was answered with a notification: from then on every body is one. */
        private var isObserving = false

        /** What protects the requests: that of the registration once the observation is established ([establish]). */
        private var security = client.config.security

        /** The notification body being assembled. */
        private var notification: Notification? = null

        /** ETags of notification bodies delivered, given up or stale, so that their late blocks start no body. */
        private val finished = ArrayDeque<ByteArray>()

        suspend fun run(): Outcome {
            try {
                start()
                while (true) {
                    outcome?.let { return it }
                    step()
                }
            } finally {
                withContext(NonCancellable) { end() }
            }
        }

        /** Sends the request, or the first blocks of its body. */
        private suspend fun start() {
            val upload = uploadBlockSize()
            val leased = if (upload != null) body.size.toInt() else UdpMessageCodec.encode(request).size
            if (mode == BodyMode.NON || upload != null) {
                try {
                    prepare(request, leased.takeIf { mode == BodyMode.NON })
                } catch (e: CoapException) {
                    // Any other cause is a failure of what it sent, which would only fail once more. And RFC 7959
                    // has no registration in blocks.
                    val isRegistrationInBlocks = observer != null && upload != null
                    if (e.cause !is MessageSecurityException || isRegistrationInBlocks) throw e
                    logger.debug { "RFC 7959 for $method: ${e.message}" }
                    outcome = Outcome.NotReady
                    return
                }
            }
            if (upload != null) startUpload(upload) else startDownload()
        }

        /** Waits for what happens next, a message or the time for something, and acts on it. */
        private suspend fun step() {
            val deadline = nextDeadline()
            val wait = deadline - endpoint.now()
            val event = when {
                // An observation with no body in progress waits for its next notification, however long.
                deadline.isInfinite() -> inbox.receive()
                wait.isPositive() -> inbox.receive(wait)
                else -> inbox.tryReceive()
            }
            if (event == null) onTimer() else onEvent(event)
        }

        // ---------------------------------------------------------------- a download in pieces

        /** What ended the download, for who asks for more after that. */
        private var failure: CoapException? = null

        /** The response without its body, and the size of that, once it has [begun][begin]. */
        val head: CoapMessage get() = checkNotNull(receiver?.head) { "No block of the body came" }
        val size: Long get() = checkNotNull(receiver).size

        /**
         * Until when another body may still take the place of the one that comes, or null. A server that takes longer than
         * NON_RECEIVE_TIMEOUT for its answer gets the request more than once, answers each copy with a body of its own (RFC
         * 9177 §4.4), and keeps only the last. The application that has a part of one cannot go over to the next, so it gets
         * nothing before the other copies are answered, or had twice the time that the first answer took.
         */
        private fun replaceableUntil(): Duration? {
            if (!isBeginning || receiver?.isWhole == true) return null
            val originals = sent.values.filter { it.isOriginal }
            val answerTime = originals.mapNotNull { it.answerTime }.maxOrNull() ?: return null
            return originals.filter { it.answerTime == null }.maxOfOrNull { it.sentAt + answerTime * 2 }
        }

        /** Whether the application has nothing of the response yet, for a download in pieces. */
        private var isBeginning = false

        /** Runs until the first block of the body came, then null, or until there is none to take in pieces. */
        suspend fun begin(): Outcome? {
            isBeginning = true
            start()
            while (true) {
                outcome?.let {
                    // What the application does next, or RFC 7959 in place of this, needs the slot.
                    end()
                    return it
                }
                if (receiver?.head != null && replaceableUntil()?.let { endpoint.now() < it } != true) break
                step()
            }
            isBeginning = false
            releaseLease()
            return null
        }

        /**
         * Calls [give] with the next piece of the body, or returns without after the last. What came while the application
         * had the one before waits.
         */
        suspend fun next(give: (ByteArray) -> Unit) {
            failure?.let { throw it }
            val receiver = checkNotNull(receiver)
            lastActivity = endpoint.now()
            receiver.onResumed(lastActivity)
            while (true) {
                val piece = receiver.take()?.also(give)
                when {
                    receiver.isAtEnd -> end()
                    piece != null -> releaseLease()
                }
                if (piece != null || receiver.isAtEnd) return
                try {
                    step()
                } catch (e: CoapException) {
                    failure = e
                    throw e
                }
            }
        }

        /**
         * Lets message security get the server ready for the body of [message], and takes the lease of a Non-confirmable
         * one, of [leased] bytes. In this order, since what message security sends or waits for may need the slot (RFC
         * 9668 §3.2.1), and again when that has changed by the time the body has the slot.
         */
        private suspend fun prepare(message: CoapMessage, leased: Int?) {
            while (true) {
                client.prepareBody(peer, message, mayWait = true)
                if (leased != null) lease = endpoint.leaseBody(peer, leased)
                if (client.prepareBody(peer, message, mayWait = false)) return
                lease?.let { endpoint.releaseBody(it) }
                lease = null
            }
        }

        /** Forgets every token of the body (RFC 9177 §4.3) and gives the lease back. */
        suspend fun end() {
            for (request in sent.values.toList()) request.exchange.cancel()
            sent.clear()
            followUps.clear()
            lease?.let { if (!keepsLease) endpoint.releaseBody(it) }
        }

        // ---------------------------------------------------------------- upload

        /**
         * The block size for an upload, or null when the body fits one message with Q-Block2, as the
         * request then goes whole (§4.3). One size serves the whole body, chosen to leave room for Q-Block1,
         * Size1 and Request-Tag next to the request's options.
         */
        private fun uploadBlockSize(): Int? {
            if (body.size == 0L) return null
            val reserve = client.securityReserve
            val single = request.toBuilder().options { qBlock2(BlockOption(0, true, downloadSizeExponent())) }.build()
            val limit = client.config.preferredBlockSize
            val isSmall = mayGoWhole && body.size <= (limit ?: Int.MAX_VALUE)
            if (isSmall && limits.fits(Blockwise.withLongestToken(single), reserve)) return null
            val header = Blockwise.withLongestToken(base).toBuilder().options {
                qBlock1(BlockOption(BlockOption.MAX_NUMBER, true, MAX_EXPONENT))
                size1(body.size)
                requestTag(ByteArray(TAG_LENGTH))
            }.build()
            return Blockwise.fittingBlockSize(limits, header, reserve, limit ?: Blockwise.MAX_BLOCK_SIZE)
                ?: throw CoapException("Request options leave no room for a Q-Block1 block", CoapException.Reason.MESSAGE_TOO_LARGE)
        }

        private suspend fun startUpload(blockSize: Int) {
            Blockwise.checkNumbered(body.size, blockSize)
            generation++
            requestTag = nextRequestTag()
            sequences.clear()
            val sender = QBlock1Sender(
                size1 = body.size.toInt(),
                blockSize = blockSize,
                mode = mode,
                timing = timing,
                nonTimeoutRandom = nonTimeoutRandom(),
                resendsLastBlock = method in REPEATABLE_WITH_BODY,
                mayRestart = mayShrink,
                allowsBert = limits.allowsBert,
                maySendAgain = maySendAgain,
            )
            this.sender = sender
            logger.debug { "Q-Block1 ${method} of ${body.size} bytes in ${sender.count} blocks of $blockSize, $mode" }
            uploadActions(sender.start(endpoint.now()))
        }

        private suspend fun uploadActions(actions: List<QBlockAction<Int>>) {
            val sender = checkNotNull(sender)
            for (action in actions) {
                when (action) {
                    is QBlockAction.SendBlock -> sendBlock(sender, action.num, action.more, action.ref)
                    is QBlockAction.Release -> action.refs.forEach { sequence -> sequences.remove(sequence)?.let { release(it) } }
                    is QBlockAction.Deliver -> onUploadResponse(checkNotNull(action.ref), action.message)
                    is QBlockAction.Fail -> fail(action.reason, action.diagnostic)
                    is QBlockAction.Restart -> {
                        logger.debug { "The upload starts again with blocks of ${action.blockSize} bytes" }
                        if (action.blockSize < sender.blockSize) mayShrink = false else maySendAgain = false
                        startUpload(action.blockSize)
                    }
                    is QBlockAction.Drop -> logger.debug { "Dropped a response: ${action.reason}" }
                    else -> Unit
                }
            }
        }

        private suspend fun sendBlock(sender: QBlock1Sender, num: Long, more: Boolean, sequence: Int) {
            val offset = num * sender.blockSize
            val bytes = body.readForRequest(offset, minOf(body.size - offset, sender.blockSize.toLong()).toInt())
            val block = base.toBuilder().apply {
                payload = bytes
                options {
                    qBlock1(BlockOption(num, more, sender.sizeExponent))
                    size1(body.size)
                    requestTag(requestTag)
                }
            }.build()
            val exchange = try {
                open(block, sequence)
            } catch (e: CoapException) {
                if (e.reason != CoapException.Reason.IDENTIFIERS_EXHAUSTED) throw e
                val spare = sender.releaseFirstAcknowledged()?.let { sequences.remove(it) } ?: throw e
                release(spare)
                open(block, sequence)
            }
            sequences[sequence] = exchange.key.token
            // Appendix B: the response may come on it, but hardly does ([QBlock1Sender]).
            if (mode == BodyMode.RELIABLE && num > 0 && more) endpoint.markSpare(exchange)
        }

        /** The response [message] ended the upload; it arrived on [sequence]. */
        private suspend fun onUploadResponse(sequence: Int, message: CoapMessage) {
            if (isRejection(message)) return
            // §4.7, Figure 15: every later request for blocks, of this response body or of a notification body of a
            // registration uploaded so, repeats the method, options and Request-Tag of the upload, without Q-Block1
            // and payload, also when this response came whole.
            followUpBase = base.toBuilder().options { requestTag(requestTag) }.build()
            val block = message.options.qBlock2
            when {
                block != null && (block.number != 0L || block.more) -> {
                    startReceiver()
                    onBlock(message, isFollowUp = false)
                }
                message.options.block2?.more == true ->
                    outcome = Outcome.Rfc7959(message, followUpBase, isWhole = carriesBody)
                else -> done(message)
            }
            logger.debug { "Upload ended with ${message.code} on request $sequence" }
        }

        // ---------------------------------------------------------------- download

        private suspend fun startDownload() {
            followUpBase = request.toBuilder().apply {
                if (method != CoapCode.FETCH && method != CoapCode.GET) payload = ByteArray(0)
            }.build()
            sizeExponent = downloadSizeExponent()
            val message = request.toBuilder().options { qBlock2(BlockOption(0, true, sizeExponent)) }.build()
            original = message
            sendOriginal(message)
        }

        private suspend fun sendOriginal(message: CoapMessage) {
            originalSentAt = endpoint.now()
            open(message, sequence = null)
        }

        /** The SZX proposed for response blocks: the configured block size, or the largest that fits. */
        private fun downloadSizeExponent(): Int {
            val estimate = CoapMessage.build {
                code = CoapCode.CONTENT
                token = ByteArray(CoapMessage.MAX_TOKEN_LENGTH)
                options {
                    etag(ByteArray(MAX_ETAG_LENGTH))
                    size2(UInt.MAX_VALUE.toLong())
                    qBlock2(BlockOption(BlockOption.MAX_NUMBER, true, MAX_EXPONENT))
                    contentFormat(ContentFormat.MISSING_BLOCKS_CBOR_SEQ)
                    maxAge(UInt.MAX_VALUE.toLong())
                }
            }
            val size = client.config.preferredBlockSize
                ?: Blockwise.fittingBlockSize(limits, estimate, client.securityReserve)
                ?: Blockwise.MIN_BLOCK_SIZE
            return BlockOption.sizeExponentFor(size)
        }

        private fun startReceiver() {
            receiver = QBlock2Receiver(
                mode = mode,
                timing = timing,
                maxBodySize = client.config.maxResponseBodySize,
                restartable = method == CoapCode.GET || method == CoapCode.FETCH,
                missingBlockMBit = config.missingBlockMBit,
                allowsBert = limits.allowsBert,
                carriesBody = carriesBody,
                window = if (isStreamed) client.config.maxResponseBodySize else null,
            )
        }

        /** A response, on the request [origin], that is not part of an upload in progress. */
        private suspend fun onDownloadResponse(origin: Sent, message: CoapMessage) {
            val violation = QBlockCheck.response(message, limits.allowsBert)
            if (violation != null) {
                if (hasBlock) return logger.debug { "Dropped a response: $violation" }
                fail(CoapException.Reason.BAD_RESPONSE, "Response rejected: $violation")
            }
            val block = message.options.qBlock2
            if (block != null) return onBlock(message, isFollowUp = origin.blocks != null)
            val echoValue = message.options.echo
            val isChallenge = message.code == CoapCode.UNAUTHORIZED && echoValue != null && client.config.echoRetry
            if (isChallenge && origin.echo !== echo && origin.blocks == null) {
                // To a copy sent before the last challenge arrived. Only what answers the repeat with its value counts.
                return logger.debug { "Dropped a 4.01 with Echo to a request sent before the Echo value was known" }
            }
            if (hasBlock) {
                // A request for blocks was answered with something else than a block.
                if (message.code.isSuccess) return logger.debug { "Dropped a ${message.code} without Q-Block2" }
                val blocks = origin.blocks
                if (isChallenge && blocks != null && !origin.isEchoRetry) {
                    // RFC 9175 §2.3: a server that checks addresses challenges a client whose address changed.
                    logger.debug { "4.01 with Echo to a request for blocks; repeating it with the Echo value" }
                    echo = origin.exchange.echoOf(message)
                    sendFollowUp(blocks, isEchoRetry = true)
                    return
                }
                fail(CoapException.Reason.BLOCKWISE_FAILED, "A request for blocks was answered with ${message.code}")
            }
            val original = original
            val nextEcho = if (isChallenge) client.echoToReturn(origin.exchange, message, originalEchoes) else null
            if (nextEcho != null && original != null) {
                logger.debug { "4.01 with Echo; repeating the request with it" }
                echo = nextEcho
                originalEchoes++
                // The repeat gets the whole ladder of a request without answer (§7.2).
                originalResends = 0
                sendOriginal(original)
                return
            }
            if (isRejection(message)) return
            if (message.options.block2?.more == true) {
                outcome = Outcome.Rfc7959(message, followUpBase, isWhole = carriesBody)
                return
            }
            done(message)
        }

        private suspend fun onBlock(message: CoapMessage, isFollowUp: Boolean) {
            val block = checkNotNull(message.options.qBlock2)
            if (!hasBlock && block.number == 0L && !block.more) {
                // A body of one block needs no assembly, and libcoap sends it without ETag and Size2.
                return done(message)
            }
            hasBlock = true
            sizeExponent = block.sizeExponent
            val receiver = receiver ?: run {
                startReceiver()
                checkNotNull(receiver)
            }
            downloadActions(receiver.onBlock(endpoint.now(), message, isFollowUp))
        }

        private suspend fun downloadActions(actions: List<QBlockAction<Nothing>>) {
            for (action in actions) {
                when (action) {
                    is QBlockAction.SendContinue -> sendFollowUp(listOf(BlockOption(action.num, true, sizeExponent)))
                    is QBlockAction.RequestMissing -> {
                        endpoint.report(EndpointEvent.QBlockRecovery(peer, isRequestedByPeer = false, blocks = action.blocks.map { it.number }))
                        sendFollowUp(action.blocks)
                    }
                    is QBlockAction.Deliver -> done(action.message)
                    is QBlockAction.Fail -> fail(action.reason, action.diagnostic)
                    is QBlockAction.Discard -> {
                        endpoint.report(EndpointEvent.PartialBodyDropped(peer, action.reason))
                        fail(CoapException.Reason.BLOCKWISE_FAILED, "The response body was given up: ${action.reason}")
                    }
                    is QBlockAction.Drop -> logger.debug { "Dropped a block: ${action.reason}" }
                    else -> Unit
                }
            }
        }

        /**
         * A Continue or a request for missing blocks (§4.4): the request without Observe, ETag, payload (but that
         * of a FETCH or GET) or Q-Block1, with one Q-Block2 option per entry of [blocks].
         */
        private suspend fun sendFollowUp(blocks: List<BlockOption>, isEchoRetry: Boolean = false) {
            val message = followUpBase.toBuilder().options {
                remove(CoapOptions.OBSERVE.number)
                remove(CoapOptions.ETAG.number)
                remove(CoapOptions.Q_BLOCK1.number)
                remove(CoapOptions.Q_BLOCK2.number)
                remove(CoapOptions.SIZE1.number)
                blocks.forEach { addQBlock2(it) }
            }.build()
            if ((isObserving || isStreamed) && lease == null && !confirmable && capabilities.hasMessageTypes) {
                // §7.2: the requests for a Non-confirmable notification body take one NSTART slot for the body, and those of
                // a body in pieces until the application has the next one.
                prepare(message, UdpMessageCodec.encode(message).size)
            }
            val exchange = open(message, sequence = null, blocks = blocks, isEchoRetry = isEchoRetry)
            notification?.requests?.add(exchange.key.token)
            followUps.addLast(exchange)
            while (followUps.size > MAX_OPEN_FOLLOW_UPS) release(followUps.removeFirst().key.token)
        }

        // ---------------------------------------------------------------- events and time

        private suspend fun onEvent(event: ExchangeEvent) {
            val origin = sent[event.exchange.key.token] ?: return
            val now = endpoint.now()
            lastActivity = now
            val sender = sender?.takeIf { !it.isFinished && origin.generation == generation }
            val sequence = origin.sequence?.takeIf { sender != null }
            when (event) {
                is ExchangeEvent.Response -> {
                    val message = event.message
                    if (origin.answerTime == null) origin.answerTime = now - origin.sentAt
                    if (isObserving) {
                        onObserved(origin, message)
                    } else {
                        val observe = message.options.observe
                        if (observer != null && registrationToken == null && origin.blocks == null && observe != null) {
                            registrationToken = event.exchange.key.token
                            registrationObserve = observe
                        }
                        if (sender != null && sequence != null) {
                            onUploadEvent(sender, sequence, origin.exchange, message)
                        } else {
                            onDownloadResponse(origin, message)
                        }
                    }
                    if (message.code != CoapCode.UNAUTHORIZED || message.options.echo == null) {
                        answered = true
                        acknowledged = null
                    } else if (acknowledged == event.exchange.key.token) {
                        // The ACK before a 4.01 with Echo counts no more than the 4.01.
                        answered = false
                        acknowledged = null
                    }
                }
                is ExchangeEvent.Unverified -> onUnverified(event.message)
                is ExchangeEvent.Acknowledged -> {
                    if (!answered) acknowledged = event.exchange.key.token
                    answered = true
                    if (sender != null && sequence != null) uploadActions(sender.onAcknowledged(now, sequence))
                }
                is ExchangeEvent.Reset -> {
                    sent.remove(event.exchange.key.token)
                    when {
                        !answered -> onRejectedWithReset(origin)
                        sender != null && sequence != null -> {
                            val reason = "A Q-Block1 block was answered with a Reset"
                            support.rejected(peer, isProtected, reason, isVerified = !origin.isProtected)
                            uploadActions(sender.onReset(now, sequence))
                        }
                        else -> logger.debug { "A request for blocks was answered with a Reset" }
                    }
                }
                is ExchangeEvent.TimedOut -> {
                    sent.remove(event.exchange.key.token)
                    when {
                        isObserving -> logger.debug { "A request for blocks of a notification was not acknowledged" }
                        sender != null && sequence != null -> uploadActions(sender.onTimeout(now, sequence))
                        origin.sequence != null || hasBlock -> logger.debug { "A request of the body was not acknowledged" }
                        else -> fail(CoapException.Reason.TRANSMISSION_TIMEOUT, "No ACK from $peer after MAX_RETRANSMIT retransmissions")
                    }
                }
                // The endpoint forgot the peer's capability already if its session ended or its connection closed.
                is ExchangeEvent.Failed -> throw event.cause
            }
        }

        /**
         * A Reset answered [origin] before anything else did: a server without Q-Block rejects a Non-confirmable request
         * so, and did not process it (RFC 7252 §5.4.1, §4.3). Of a protected request nobody vouches for that: a Reset is
         * outside message security, so whoever saw the Message ID may have sent it while the handler runs. Sent again,
         * the request is a new one to the replay window (RFC 8613 §7.4), and the handler runs a second time. So a method
         * that must not run twice ends here, as it does without Q-Block, and the application decides (ADR 0008).
         */
        private suspend fun onRejectedWithReset(origin: Sent) {
            val reason = "$method was answered with a Reset"
            if (origin.isProtected && method !in REPEATABLE) {
                support.rejected(peer, isProtected, reason, isVerified = false)
                fail(CoapException.Reason.RESET, "Request rejected with RST by $peer")
            }
            outcome = Outcome.Fallback(reason, isVerified = !origin.isProtected)
        }

        /**
         * An error without message security answered a request of a protected body ([ExchangeEvent.Unverified]):
         * nothing of the body changes for it (ADR 0008), so no block is sent again for a 4.08, no Echo value is
         * taken, and a 4.02 neither falls back nor tells [QBlockSupport] that the peer rejects Q-Block. An
         * established observation ignores it, as it ignores a notification that fails verification; any other
         * body ends with [CoapException.Reason.UNVERIFIED_RESPONSE], which carries it, instead of waiting for its
         * timeout.
         */
        private fun onUnverified(message: CoapMessage) {
            if (isObserving) {
                logger.debug { "Dropped an unverified ${message.code} to a protected observation" }
                return
            }
            logger.debug { "Q-Block transfer ended with an unverified ${message.code}" }
            throw ClientExchange.unverified(message, "sent without message security")
        }

        private suspend fun onUploadEvent(
            sender: QBlock1Sender,
            sequence: Int,
            exchange: ClientExchange,
            message: CoapMessage,
        ) {
            val echoValue = message.options.echo
            if (message.code == CoapCode.UNAUTHORIZED && echoValue != null) {
                if (!client.config.echoRetry) {
                    uploadActions(sender.abandon())
                    return done(message)
                }
                echo = exchange.echoOf(message)
            }
            val actions = sender.onResponse(endpoint.now(), sequence, message)
            val isMissingList = message.code == CoapCode.REQUEST_ENTITY_INCOMPLETE &&
                message.options.contentFormat == ContentFormat.MISSING_BLOCKS_CBOR_SEQ
            if (isMissingList && actions.any { it is QBlockAction.SendBlock<*> }) {
                val listed = MissingBlocks.decode(message.payload).orEmpty().filter { it < sender.count }.take(timing.maxPayloads)
                endpoint.report(EndpointEvent.QBlockRecovery(peer, isRequestedByPeer = true, blocks = listed))
            }
            uploadActions(actions)
        }

        private fun nextDeadline(): Duration {
            if (isObserving) return notification?.receiver?.nextDeadline() ?: Duration.INFINITE
            val machine = sender?.takeIf { !it.isFinished }?.nextDeadline() ?: receiver?.nextDeadline()
            val silence = lastActivity + client.requestTimeout
            return listOfNotNull(machine, unansweredDeadline(), replaceableUntil(), silence).min()
        }

        /**
         * For a Non-confirmable download that got no response at all: when to send the request again, on
         * the NON_RECEIVE_TIMEOUT ladder if its method may be repeated, or when to give up, after the whole
         * ladder (124 s by default) for POST and PATCH, as an upload does after its last block.
         */
        private fun unansweredDeadline(): Duration? {
            if (answered || original == null || mode != BodyMode.NON) return null
            return originalSentAt + if (method in REPEATABLE) timing.receiveWait(originalResends) else timing.receiveLadder
        }

        private suspend fun onTimer() {
            val now = endpoint.now()
            if (isObserving) {
                notification?.let { body ->
                    if (body.receiver.nextDeadline()?.let { it <= now } == true) notificationActions(body, body.receiver.onTimer(now))
                }
                return
            }
            sender?.takeIf { !it.isFinished }?.let { sender ->
                if (sender.nextDeadline()?.let { it <= now } == true) uploadActions(sender.onTimer(now))
            }
            if (outcome != null) return
            receiver?.let { receiver ->
                if (receiver.nextDeadline()?.let { it <= now } == true) downloadActions(receiver.onTimer(now))
            }
            if (outcome != null) return
            val original = original
            val unanswered = unansweredDeadline()
            if (original != null && unanswered != null && now >= unanswered) {
                if (method in REPEATABLE && originalResends < timing.nonMaxRetransmit) {
                    originalResends++
                    logger.debug { "No response; sending the request again ($originalResends)" }
                    sendOriginal(original)
                    return
                }
                fail(CoapException.Reason.RESPONSE_TIMEOUT, "No response from $peer")
            }
            if (now >= lastActivity + client.requestTimeout) {
                fail(CoapException.Reason.RESPONSE_TIMEOUT, "No response from $peer within ${client.requestTimeout}")
            }
        }

        // ---------------------------------------------------------------- helpers

        private suspend fun open(
            message: CoapMessage,
            sequence: Int?,
            blocks: List<BlockOption>? = null,
            isEchoRetry: Boolean = false,
        ): ClientExchange {
            val lease = lease
            val exchange = client.openExchange(
                peer, message, confirmable, ResponseMode.Inbox(inbox),
                pacing = if (lease != null) Pacing.Body(lease) else Pacing.PerMessage,
                isRecognized = RECOGNIZED_OPTIONS::contains,
                echo = echo,
                security = security,
            )
            sent[exchange.key.token] = Sent(exchange, sequence, generation, echo, endpoint.now(), blocks, isEchoRetry)
            if (message.options.observe == 0L) observer?.onRegistering(exchange.token, exchange.protectedRequest)
            lastActivity = endpoint.now()
            return exchange
        }

        private suspend fun release(token: String) {
            sent.remove(token)?.exchange?.cancel()
        }

        private fun nonTimeoutRandom(): Duration = lease?.nonTimeoutRandom ?: timing.drawNonTimeoutRandom(endpoint.config.random)

        /**
         * Whether [message] is a 4.02 that rejects Q-Block (§4.1): one before the server answered anything of
         * the body, so the request falls back to RFC 7959. Once the server took part of the body, a 4.02 rejected
         * another option (RFC 7252 §5.4.1) and is the answer; the peer's capability stays. Empty ACKs do not show that
         * it did: then a 4.02 to the request acknowledged first is a rejection, and so is any before the whole body
         * went out, which no handler can have seen.
         */
        private fun isRejection(message: CoapMessage): Boolean {
            if (message.code != CoapCode.BAD_OPTION) return false
            val first = acknowledged
            if (answered && (first == null || first != message.tokenHex && sender?.hasUnsent != true)) return false
            outcome = Outcome.Fallback("A Q-Block request was answered with 4.02", isVerified = true)
            return true
        }

        /**
         * The response [message] ended the request. For a registration, a 2.xx after a response with Observe on a
         * request of the registration is its first notification, which establishes the observation; the body
         * delivered may lack Observe when it came in answer to the client's own request for the whole body.
         */
        private suspend fun done(message: CoapMessage) {
            val response = response(message)
            val observer = observer
            val token = registrationToken
            if (observer != null && token != null && response.code.isSuccess) {
                establish(observer, token, response)
            } else {
                outcome = Outcome.Done(response)
            }
        }

        /** [message] as the application sees it: without Q-Block1, Q-Block2 and Size2. */
        private fun response(message: CoapMessage): CoapResponse {
            val options = message.options.toBuilder().apply {
                remove(CoapOptions.Q_BLOCK1.number)
                remove(CoapOptions.Q_BLOCK2.number)
                remove(CoapOptions.SIZE2.number)
            }.build()
            return CoapResponse(message.code, options, message.payload)
        }

        // ---------------------------------------------------------------- observation (RFC 7641, RFC 9177 §4.5)

        /**
         * A notification body being assembled: its ETag, the receiver of its blocks, and the tokens of the requests
         * for its blocks, whose answers alone may start a body without Observe.
         */
        private inner class Notification(val etag: ByteArray, val receiver: QBlock2Receiver) {
            val requests = HashSet<String>()
        }

        /**
         * The registration was answered with its first notification [first], with Observe on [token] (RFC 7641
         * §3.1): every other request of the registration is forgotten and its lease given back, and from now on
         * every body is a notification.
         */
        private suspend fun establish(observer: Observer, token: String, first: CoapResponse) {
            val kept = sent[token] ?: fail(CoapException.Reason.BLOCKWISE_FAILED, "The registration's token was released")
            for ((other, request) in sent.toList()) {
                if (other == token) continue
                sent.remove(other)
                request.exchange.cancel()
            }
            followUps.clear()
            sequences.clear()
            val forgets = sender != null
            sender = null
            receiver = null
            hasBlock = false
            original = null
            releaseLease()
            isObserving = true
            security = client.securityOf(kept.exchange.protectedRequest)
            logger.debug { "Observing on token $token" }
            (first.options.observe ?: registrationObserve)?.let { observer.isFresh(it, kept.isProtected) }
            observer.onEstablished(kept.exchange.token, kept.exchange.protectedRequest, forgets)
            observer.onNotification(first)
        }

        /** A message on any token of the established observation. */
        private suspend fun onObserved(origin: Sent, message: CoapMessage) {
            val observer = checkNotNull(observer)
            val isFollowUp = origin.blocks != null
            QBlockCheck.response(message, limits.allowsBert)?.let { return logger.debug { "Dropped a notification: $it" } }
            val block = message.options.qBlock2
            if (block != null) return onNotificationBlock(observer, origin, message, block)
            if (isFollowUp) return onFollowUpAnswer(origin, message)
            val observe = message.options.observe
            if (observe == null || !message.code.isSuccess) {
                // RFC 7641 §3.2: a response without Observe, or an error, ends the observation.
                outcome = Outcome.Done(response(message))
                return
            }
            if (!observer.isFresh(observe, origin.isProtected)) return
            // RFC 7641 §3.4: fresher than the body in progress, which is given up, never to be emitted after this.
            notification?.let {
                logger.debug { "A newer notification of one message supersedes the body in progress" }
                finishNotification(it)
            }
            observer.onNotification(response(message))
        }

        /** A request for blocks of a notification was answered without a block: Echo is returned once, else nothing. */
        private suspend fun onFollowUpAnswer(origin: Sent, message: CoapMessage) {
            val echoValue = message.options.echo
            val blocks = origin.blocks
            val isChallenge = message.code == CoapCode.UNAUTHORIZED && echoValue != null && client.config.echoRetry
            if (isChallenge && blocks != null && !origin.isEchoRetry) {
                // RFC 9175 §2.3: a server that checks addresses challenges a client whose address changed.
                echo = origin.exchange.echoOf(message)
                sendFollowUp(blocks, isEchoRetry = true)
                return
            }
            logger.debug { "A request for blocks of a notification was answered with ${message.code}" }
        }

        /**
         * A block of a notification body (§4.5): it continues the body in progress when it carries that body's
         * ETag, or no ETag at all (libcoap's answer after it ran its handler again, which the receiver takes for a
         * changed representation). Otherwise it starts a new body, which supersedes the one in progress, when it
         * is fresher than every one before (RFC 7641 §3.4), or, without Observe, when it answers a request for
         * blocks of the body in progress ([origin] being one), which the server ran its handler again for: an
         * answer to a request of an earlier body may be older than the bodies since. That request then goes with
         * the new body rather than the old one, since the rest of the new body comes on its token. It starts none
         * for a registration uploaded with Q-Block1, whose requests for blocks leave its body out, so that the
         * handler answered something else (§4.7). A body of one block needs no assembly.
         */
        private suspend fun onNotificationBlock(observer: Observer, origin: Sent, message: CoapMessage, block: BlockOption) {
            val followUp = origin.exchange.key.token.takeIf { origin.blocks != null }
            val etag = message.options.etags.singleOrNull()
            val current = notification
            if (current != null && (etag == null || current.etag.contentEquals(etag))) {
                return notificationActions(current, current.receiver.onBlock(endpoint.now(), message))
            }
            if (etag != null && finished.any { it.contentEquals(etag) }) {
                return logger.debug { "Dropped a block of a finished notification" }
            }
            val observe = message.options.observe
            if (observe == null && (!carriesBody || current == null || followUp !in current.requests)) {
                return logger.debug { "Dropped a block of a new body without Observe" }
            }
            if (observe != null && !observer.isFresh(observe, origin.isProtected)) {
                etag?.let { finish(it) }
                return logger.debug { "Dropped a stale notification $observe (RFC 7641 §3.4)" }
            }
            // Without Observe, the block answers a request for blocks of the body in progress, which the server
            // ran its handler again for: the rest of the new body comes on that request's token, so it is kept.
            val carried = if (observe == null) followUp?.also { current?.requests?.remove(it) } else null
            current?.let {
                logger.debug { "A newer notification supersedes the one in progress (§4.4)" }
                finishNotification(it)
            }
            if (block.number == 0L && !block.more) {
                etag?.let { finish(it) }
                carried?.let { releaseFollowUp(it) }
                return observer.onNotification(response(message))
            }
            if (etag == null) return logger.debug { "Dropped a block without ETag" }
            sizeExponent = block.sizeExponent
            val bodyMode = BodyMode.of(message.type, capabilities)
            val receiver = QBlock2Receiver(
                mode = bodyMode,
                timing = timing,
                maxBodySize = client.config.maxResponseBodySize,
                restartable = true,
                missingBlockMBit = config.missingBlockMBit,
                allowsBert = limits.allowsBert,
                carriesBody = carriesBody,
            )
            val next = Notification(etag, receiver)
            carried?.let { next.requests += it }
            notification = next
            notificationActions(next, receiver.onBlock(endpoint.now(), message))
        }

        private suspend fun notificationActions(body: Notification, actions: List<QBlockAction<Nothing>>) {
            for (action in actions) {
                when (action) {
                    is QBlockAction.SendContinue -> sendFollowUp(listOf(BlockOption(action.num, true, sizeExponent)))
                    is QBlockAction.RequestMissing -> {
                        val numbers = action.blocks.map { it.number }
                        endpoint.report(EndpointEvent.QBlockRecovery(peer, isRequestedByPeer = false, blocks = numbers))
                        sendFollowUp(action.blocks)
                    }
                    is QBlockAction.Deliver -> {
                        finishNotification(body)
                        checkNotNull(observer).onNotification(response(action.message))
                    }
                    is QBlockAction.Discard -> {
                        // §4.4: the partial body is given up; the observation waits for the next notification.
                        endpoint.report(EndpointEvent.PartialBodyDropped(peer, action.reason))
                        finishNotification(body)
                    }
                    is QBlockAction.Fail -> fail(action.reason, action.diagnostic)
                    is QBlockAction.Drop -> logger.debug { "Dropped a block: ${action.reason}" }
                    else -> Unit
                }
            }
        }

        /**
         * [body] is delivered, given up or superseded: its ETag is remembered, and the tokens of its requests, its
         * Continues and requests for missing blocks, are released with the lease they took, so only the
         * observation's own token stays (§4.4). A late answer on one of them gets a Reset, which the server takes
         * for that request alone (§4.5: it carries no Observe).
         */
        private suspend fun finishNotification(body: Notification) {
            finish(body.etag)
            if (notification === body) notification = null
            for (token in body.requests) release(token)
            followUps.removeAll { it.key.token in body.requests }
            releaseLease()
        }

        /** Forgets the Continue or request for missing blocks on [token] (§4.3). */
        private suspend fun releaseFollowUp(token: String) {
            release(token)
            followUps.removeAll { it.key.token == token }
        }

        private fun finish(etag: ByteArray) {
            finished.addLast(etag)
            while (finished.size > MAX_FINISHED) finished.removeFirst()
        }

        private suspend fun releaseLease() {
            lease?.let { endpoint.releaseBody(it) }
            lease = null
        }

        private suspend fun fail(reason: CoapException.Reason, diagnostic: String): Nothing {
            if (reason == CoapException.Reason.RESPONSE_TIMEOUT && !answered && mode == BodyMode.NON) {
                // §7.2: a body that never got a response probes no faster than PROBING_RATE, and the peer
                // may no longer take Q-Block.
                keepsLease = true
                support.invalidate(peer)
            }
            logger.debug { "Q-Block transfer failed: $diagnostic" }
            // A body that got only responses failing verification says so, with the last of them as cause.
            if (reason == CoapException.Reason.RESPONSE_TIMEOUT) throw ClientExchange.responseTimeout(diagnostic, sent.values.map { it.exchange })
            throw CoapException(diagnostic, reason)
        }
    }

    companion object {
        /** The critical options of a Q-Block exchange: Block1 and Block2, so a mix is seen, and Q-Block1 and Q-Block2. */
        val RECOGNIZED_OPTIONS: Set<Int> = ClientExchange.BLOCKWISE_OPTIONS + setOf(CoapOptions.Q_BLOCK1.number, CoapOptions.Q_BLOCK2.number)

        /** Options with which the application manages blocks itself. */
        private val OWN_BLOCK_OPTIONS = listOf(
            CoapOptions.BLOCK1.number, CoapOptions.BLOCK2.number, CoapOptions.Q_BLOCK1.number, CoapOptions.Q_BLOCK2.number,
        )

        /** Methods that may be sent again (RFC 7252 §5.1, RFC 8132 §2, §3). */
        private val REPEATABLE = setOf(CoapCode.GET, CoapCode.FETCH, CoapCode.PUT, CoapCode.DELETE, CoapCode.IPATCH)

        /** Methods with a body whose last block may be sent again: PUT, FETCH and iPATCH. */
        private val REPEATABLE_WITH_BODY = setOf(CoapCode.PUT, CoapCode.FETCH, CoapCode.IPATCH)

        /** How many Continues and requests for missing blocks keep their tokens; older ones are forgotten. */
        const val MAX_OPEN_FOLLOW_UPS = 16

        /** How many ETags of finished notification bodies are remembered: enough for blocks late by a few bodies. */
        private const val MAX_FINISHED = 8

        private const val TAG_LENGTH = 4
        private const val MAX_ETAG_LENGTH = 8
        private const val MAX_EXPONENT = 6
    }
}
