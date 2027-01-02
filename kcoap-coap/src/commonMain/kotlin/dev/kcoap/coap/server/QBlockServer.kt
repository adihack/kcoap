package dev.kcoap.coap.server

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.BodyLease
import dev.kcoap.coap.stack.BodyMode
import dev.kcoap.coap.stack.DeliveryOutcome
import dev.kcoap.coap.stack.DeliveryOwner
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.coap.stack.ExpiringCache
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.MessageLimits
import dev.kcoap.coap.stack.MissingBlocks
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.coap.stack.PeerLink
import dev.kcoap.coap.stack.QBlock1Receiver
import dev.kcoap.coap.stack.QBlock2Sender
import dev.kcoap.coap.stack.QBlockAction
import dev.kcoap.coap.stack.QBlockCheck
import dev.kcoap.coap.stack.QBlockTiming
import dev.kcoap.coap.stack.failureOf
import dev.kcoap.coap.stack.isPeersDoing
import dev.kcoap.log.LogTags
import dev.kcoap.transport.Endpoint
import kotlin.math.ceil
import kotlin.random.Random
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlin.time.DurationUnit
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The server side of Q-Block (RFC 9177) for a [CoapServer] with [QBlockServerConfig.isEnabled]: it drives the
 * sans-IO state machines [QBlock1Receiver] and [QBlock2Sender] (ADR 0006), which decide every block and answer,
 * and adds what they leave to a driver: the options of each message, message security, timers, bounds and
 * the address check before bursts.
 *
 * - **Admission** ([accepts], [answer]). Q-Block runs only for the requests [QBlockServerConfig] lets it run
 *   for; [CoapServer] treats the options as unrecognized for every other request (§4.1). [QBlockCheck] refuses
 *   requests that break the structural rules: 4.02 for Q-Block mixed with Block1 or Block2, 4.00 for a missing
 *   Request-Tag or Size1, a payload that does not fill its block, SZX 7 without BERT or Q-Block2 options out
 *   of order, 4.13 with Size1 above [CoapServerConfig.maxRequestBodySize].
 * - **Q-Block1 uploads** (§4.3). The blocks of a body, one operation by [OperationKey] (Request-Tag included,
 *   Size1, Echo and the Q-Block options not), go to its [PartialBody]. Its receiver answers each block: no
 *   response in the middle of a set, 2.31 with Q-Block1 when a Non-confirmable set is complete, a
 *   Non-confirmable 4.08 with Content-Format 272 listing the missing blocks, at once when a later set arrives
 *   while earlier ones have gaps and on the NON_RECEIVE_TIMEOUT ladder otherwise. The request that completes
 *   the body runs the handler with the whole body and gets the final response; the blocks of a burst are
 *   handled concurrently, so on a multi-threaded dispatcher that need not be the last one to arrive, which
 *   §4.3 allows (any token of the body, preferably the last). A Reset to a 4.08 discards
 *   the body. The final response is remembered for NON_PARTIAL_TIMEOUT, so that a block sent again gets it
 *   again (§4.3: a duplicate is answered as the first was). For a handler that takes the body in pieces
 *   ([CoapResource.handleStreamed]) the blocks go to it in order as they come, within the window of [QBlock1Receiver],
 *   and the set that it has not taken yet gets no 2.31.
 * - **Q-Block2 bodies** (§4.4, §4.7). A 2.01, 2.02, 2.04 or 2.05 with a payload, answering a request that
 *   carried Q-Block1 or Q-Block2, goes out as a [ServedBody], even when it fits one block: Non-confirmable
 *   sets of MAX_PAYLOADS blocks on the request, NON_TIMEOUT_RANDOM apart unless a Continue asks for the next
 *   set; Confirmable blocks one after the other as each is acknowledged, the first piggybacked; on a
 *   connection all at once. The body stays for its Continues and requests of missing blocks. A GET or FETCH
 *   asking for `0/M=1`, or for block 0 with Observe, runs the handler again, except a FETCH uploaded with
 *   Q-Block1, whose follow-ups carry its Request-Tag instead of its body: it gets the cached body again. For other
 *   methods only a request without payload continues a cached body: a Continue, a request of missing blocks (4.08
 *   when nothing is cached), or `0/M=1` with the body's Request-Tag. Every other request of theirs is a new one
 *   whose handler runs, also one with a payload and Q-Block2 `0/M=1` (§4.1: how a client offers Q-Block for the
 *   response to a payload); a payload next to a later Q-Block2 block gets 4.00.
 * - **Amplification** (RFC 9175 §2.4 item 3). Before a burst to a client whose address
 *   [CoapServer.mustVerifyAddress] wants verified, the request gets a 4.01 with Echo instead; libcoap's probe,
 *   a single 16-byte block, stays within the factor. What counts is everything sent in answer to one
 *   request: its first set and every later set on the timer, a separate Confirmable block with all its
 *   retransmissions. Sets that would take it beyond the factor stop; a Continue is a request of its own and
 *   is checked, or challenged, for its set. An Observe registration with Q-Block is challenged before it
 *   gets here, whatever the size of its response ([CoapServer]).
 * - **Observe** (RFC 7641, RFC 9177 §4.5). A GET or FETCH registration with Q-Block2, or a FETCH one uploaded
 *   with Q-Block1, adds an observer whose notifications are Q-Block2 bodies ([notify]): each change gives one
 *   body with an ETag of its own and the next Observe value on every block, all of them Confirmable or all
 *   Non-confirmable, on the registration's token (the token of the request that completed a Q-Block1
 *   registration, Figure 14). The registration response carries the Observe value on every block too. Blocks
 *   sent for a Continue carry it; those that answer a request for missing blocks do not. A body is the
 *   observation's one outstanding notification until every block went out (Confirmable ones acknowledged),
 *   and a Non-confirmable one, which holds one NSTART slot towards the client ([NotificationBody.lease]), for
 *   at least [CoapServerConfig.nonConfirmableNotificationInterval]; changes meanwhile fold into the next body,
 *   which ends whatever the older one still had to send. A Reset to any block of a notification (one that
 *   carries Observe), or such a Confirmable block that is not acknowledged, removes the observer (RFC 7641
 *   §3.6, §4.5); a Reset to an answer for missing blocks only drops what that request still had queued, since
 *   a client may have forgotten its token. Notification bodies are not checked against the amplification
 *   factor: a client whose address is checked verified it to register ([CoapServer]), and once that
 *   verification lapses its bodies go Confirmable ([CoapServer.mustConfirmBodies]), so an address that does
 *   not acknowledge gets one block before the observer goes. A FETCH registration uploaded in Q-Block1 whose
 *   response was lost gets it again on the token of the request that completed it, where its notifications go
 *   (§4.3), when the client sends a block again on a new token, which gets nothing of its own.
 * - **Teardown** ([forget], [close]). A peer's session or connection ending drops its bodies and timers.
 *
 * Bodies are bounded by [QBlockServerConfig]. Room in the cache is made from the bodies done sending first;
 * one that leaves it while still sending, to a newer body of its operation or because every other one is
 * sending too, finishes its sets without being found by follow-ups (at most as many as the cache holds). A
 * GET or FETCH body of one block is not cached at all. Every body with a deadline has one timer coroutine,
 * and one more expires the caches, so after NON_PARTIAL_TIMEOUT without traffic nothing is left. All state is
 * under one [Mutex], never held across a suspension; messages go out after it is released.
 */
internal class QBlockServer(
    private val server: CoapServer,
    private val endpoint: CoapEndpoint,
    private val config: CoapServerConfig,
    parent: Job,
) {
    private val qBlock = config.qBlock
    private val log = endpoint.config.loggerFactory.logger(LogTags.COAP_SERVER)
    private val timing = QBlockTiming(endpoint.parameters)
    private val reserve = if (config.security != null) config.securityReserve else 0

    /**
     * Seeded once from the endpoint's source, so tests stay reproducible, and used under [lock] only. A server
     * with Q-Block off draws nothing, so the endpoint's sequence of random values stays as it was.
     */
    private val random = if (qBlock.isEnabled) Random(endpoint.config.random.nextLong()) else Random(0)
    private val scope = CoroutineScope(endpoint.scope.coroutineContext + SupervisorJob(parent) + CoroutineName("coap-qblock"))

    private val lock = Mutex()

    /** Runs [action] under [lock], then publishes the sizes [CoapServer.stats] reads. */
    private suspend inline fun <T> locked(action: () -> T): T = lock.withLock {
        try {
            action()
        } finally {
            partialBodyCount = partials.size
            servedBodyCount = served.size + sending.size
        }
    }

    /**
     * The Q-Block1 uploads being assembled and the Q-Block2 bodies kept or still sending, for [CoapServer.stats]:
     * written when a section under [lock] ends, and read without it.
     */
    @Volatile
    var partialBodyCount: Int = 0
        private set

    @Volatile
    var servedBodyCount: Int = 0
        private set
    private val partials = LinkedHashMap<OperationKey, PartialBody>()
    private val served = ExpiringCache<OperationKey, ServedBody>(qBlock.maxCachedBodies, timing.nonPartialTimeout)

    /**
     * Bodies that left [served] while they were still sending, to a newer body of their operation or for
     * room: no request finds them any more, but their client gets the rest of the sets it is waiting for. At
     * most [QBlockServerConfig.maxCachedBodies], the oldest stopping for a new one; each goes once it is done.
     */
    private val sending = LinkedHashSet<ServedBody>()
    private val completed = ExpiringCache<OperationKey, CompletedBody>(qBlock.maxCachedBodies, timing.nonPartialTimeout)
    private var nextETag = random.nextInt()
    private var sweeper: Job? = null

    /**
     * A Q-Block1 body that was completed: the final [response] (null while the handler still runs), the
     * number of the block that completed it and that block's request ([completing]), the ETag of the Q-Block2
     * body that carried the response, if one did, and the [observation] a FETCH registration added. One that the handler
     * [ended early][isEarly] did not get all of its blocks.
     */
    private class CompletedBody(val completingNumber: Long, val isEarly: Boolean) {
        var response: CoapResponse? = null
        var etag: ByteArray? = null
        var completing: QBlockRequest? = null
        var observation: ServerObservation? = null
    }

    /** Whether Q-Block may run for [inbound]: it is on, and allowed with the request's security and transport. */
    fun accepts(inbound: InboundRequest, unprotected: UnprotectedRequest?): Boolean =
        qBlock.isEnabled && (unprotected == null || qBlock.withMessageSecurity) &&
            (inbound.link.capabilities.hasMessageTypes || qBlock.onReliableTransports)

    /**
     * The reply to [ref], a request that carries Q-Block1 or Q-Block2 and that [accepts], for [resource]; null
     * when it was rejected without one (RFC 7252 §5.4.1). With [streaming] its handler takes a body in pieces.
     */
    suspend fun answer(
        ref: QBlockRequest,
        resource: CoapResource,
        key: OperationKey,
        limits: MessageLimits,
        streaming: RequestBodyStream.Streaming?,
    ): Reply? {
        val violation = QBlockCheck.request(ref.request, limits.allowsBert, streaming?.maxSize ?: config.maxRequestBodySize.toLong())
        if (violation != null) {
            if (violation.resetIfNonConfirmable && !ref.inbound.isConfirmable) {
                // The messaging layer logs the Reset, with the diagnostic, and reports it.
                ref.inbound.reject(EndpointEvent.MessageRejected.Reason.UNRECOGNIZED_CRITICAL_OPTION, violation.diagnostic)
                return null
            }
            log.debug { "Refused a Q-Block request from ${ref.inbound.peer}: $violation" }
            val refusal = CoapResponse.error(violation.code, violation.diagnostic)
            return Reply.Single(violation.size1?.let { size1 -> refusal.withOptions { size1(size1) } } ?: refusal)
        }
        if (ref.request.options.qBlock1 == null) return download(ref, resource, key, limits)
        return receive(ref, resource, key, limits, streaming)
    }

    /**
     * [response], held back from [ref]'s request until the client verified its address (RFC 9175 §2.4 item 3),
     * now that its repeat with Echo came: as a Q-Block2 body when it is one.
     */
    suspend fun serve(ref: QBlockRequest, response: CoapResponse, key: OperationKey, limits: MessageLimits): Reply =
        shape(ref, response, key, limits)

    // ---------------------------------------------------------------- Q-Block1 (RFC 9177 §4.3)

    private sealed interface Upload {
        /** A block of a completed body that gets the final response again. */
        class Repeat(val record: CompletedBody) : Upload

        /** A block of a completed body that gets nothing, as the first copy did. */
        data object Duplicate : Upload

        /** A new body beyond [limit]. */
        class Refused(val limit: Limit) : Upload

        /**
         * What [body]'s receiver answers; [record] when the block completed the body, and [evicted], the peer
         * whose record of a completed body gave way to it. For a handler that takes the body in pieces, [piece] is the last
         * one the block brought, and [isBehind] says that the handler has more than a set of them before it.
         */
        class Next(
            val body: PartialBody,
            val action: QBlockAction<QBlockRequest>,
            val piece: RequestBodyStream.Piece? = null,
            val isBehind: Boolean = false,
            val record: CompletedBody? = null,
            val evicted: Endpoint? = null,
        ) : Upload
    }

    private suspend fun receive(
        ref: QBlockRequest,
        resource: CoapResource,
        key: OperationKey,
        limits: MessageLimits,
        streaming: RequestBodyStream.Streaming?,
    ): Reply {
        val block = checkNotNull(ref.request.options.qBlock1)
        val now = endpoint.now()
        return when (val upload = locked { receive(ref, key, block, now, streaming) }) {
            is Upload.Repeat -> repeat(ref, key, upload.record, limits)
            Upload.Duplicate -> Reply.None
            is Upload.Refused -> refuse(ref.inbound.peer, upload.limit)
            is Upload.Next -> {
                upload.evicted?.let { endpoint.report(EndpointEvent.LimitReached(it, Limit.CACHED_BODIES)) }
                endedEarly(ref, resource, upload, limits) ?: next(ref, resource, upload, limits)
            }
        }
    }

    /** Under [lock]: hands the block to its body, starting one if it is the first. */
    private fun receive(
        ref: QBlockRequest,
        key: OperationKey,
        block: BlockOption,
        now: Duration,
        streaming: RequestBodyStream.Streaming?,
    ): Upload {
        completed.get(key, now)?.let { record ->
            val isFinal = !block.more || block.number == record.completingNumber || showsLoss(record, block.number)
            return if (isFinal && record.response != null) Upload.Repeat(record) else Upload.Duplicate
        }
        var isFirst = false
        val body = partials[key] ?: run {
            val limit = when {
                partials.size >= qBlock.maxPartialBodies -> Limit.PARTIAL_BODIES
                partials.values.count { it.peer == key.peer } >= qBlock.maxBodiesPerPeer -> Limit.BODIES_PER_PEER
                else -> null
            }
            if (limit != null) return Upload.Refused(limit)
            val mode = BodyMode.of(ref.inbound.message.type, ref.inbound.link.capabilities)
            isFirst = true
            val window = if (streaming == null) null else config.maxRequestBodySize
            PartialBody(key, QBlock1Receiver(ref.request, mode, timing, now, window)).also { partials[key] = it }
        }
        body.settle(now)
        val action = body.receiver.onBlock(now, ref.request, ref).single()
        if (isFirst && action is QBlockAction.Reject) {
            // Nothing of the body was taken, so nothing of it stays (plan row 39: refused before any state).
            removePartial(body)
            return Upload.Next(body, action)
        }
        if (isFirst && streaming != null) body.stream = streaming.begin(opening(ref.request))
        val piece = body.feed()
        if (!body.receiver.isComplete) {
            if (body.receiver.isDiscarded) removePartial(body) else schedule(body)
            return Upload.Next(body, action, piece, body.isBehind(timing.maxPayloads))
        }
        removePartial(body)
        val (record, evicted) = complete(key, block, now, isEarly = false)
        return Upload.Next(body, action, piece, record = record, evicted = evicted)
    }

    /**
     * Whether block [num] shows that the client did not get the response that ended its upload early: it begins another set.
     * With the response a client sends no more, and without one it would go on until it may send no further block (§7.2).
     */
    private fun showsLoss(record: CompletedBody, num: Long): Boolean {
        val set = timing.sets.of(num)
        return record.isEarly && set > timing.sets.of(record.completingNumber) && num == timing.sets.first(set)
    }

    /**
     * Under [lock]: the body with [key] ended with [block]. From now on a copy of a block is a duplicate of a completed
     * body, also while the handler runs. Returns the record of it, and the peer whose record gave way.
     */
    private fun complete(
        key: OperationKey,
        block: BlockOption,
        now: Duration,
        isEarly: Boolean,
    ): Pair<CompletedBody, Endpoint?> {
        val record = CompletedBody(block.number, isEarly)
        val evicted = completed.put(key, record, now)?.peer
        ensureSweeper()
        return record to evicted
    }

    /** [request], that of the first block that came, as the handler of a body in pieces gets it: with the size of the body. */
    private fun opening(request: CoapMessage): CoapMessage = request.toBuilder().apply {
        payload = ByteArray(0)
        options { remove(CoapOptions.Q_BLOCK1.number) }
    }.build()

    /**
     * For a block [ref] of a body that a handler takes in pieces, and not its last: the reply that ends the upload, when the
     * handler answered with an error already, which may come on any request of the body (§4.3). A success before the end
     * waits for the last block. Otherwise null, once the handler is done with the block where waiting for that slows the
     * client down ([pace]).
     */
    private suspend fun endedEarly(ref: QBlockRequest, resource: CoapResource, upload: Upload.Next, limits: MessageLimits): Reply? {
        val body = upload.body
        val stream = body.stream?.takeIf { upload.record == null } ?: return null
        val answer = stream.answerNow() ?: upload.piece?.let { pace(ref, stream, it, upload) }
        val error = answer?.takeUnless { it.isSuccess } ?: return null
        val (record, evicted) = locked {
            // Another request of the body got the answer, or its last block came meanwhile and will.
            if (body.isDropped) return Reply.None
            removePartial(body)
            complete(body.key, checkNotNull(ref.request.options.qBlock1), endpoint.now(), isEarly = true)
        }
        evicted?.let { endpoint.report(EndpointEvent.LimitReached(it, Limit.CACHED_BODIES)) }
        return complete(ref, resource, body.key, opening(ref.request), record, limits, error)
    }

    /**
     * Waits until the handler is done with [piece], or has an answer, where the client waits for what [ref] gets: a 2.31
     * asks for the next set (§7.2), and a Confirmable block lets the next one go (§7.1), until messaging acknowledges it by
     * itself. Every other block gets nothing, and holding its request would only keep others from being served.
     */
    private suspend fun pace(
        ref: QBlockRequest,
        stream: RequestBodyStream,
        piece: RequestBodyStream.Piece,
        upload: Upload.Next,
    ): CoapResponse? = when {
        ref.inbound.isConfirmable -> withTimeoutOrNull(endpoint.config.separateResponseDelay ?: Duration.INFINITE) { stream.answerAfter(piece) }
        upload.action is QBlockAction.Send231 && !upload.isBehind -> stream.answerAfter(piece)
        else -> null
    }

    private suspend fun next(ref: QBlockRequest, resource: CoapResource, upload: Upload.Next, limits: MessageLimits): Reply {
        val body = upload.body
        return when (val action = upload.action) {
            is QBlockAction.NoResponse -> Reply.None
            // The client sends its next set some time later without a 2.31 (§7.2), which is soon enough.
            is QBlockAction.Send231 if upload.isBehind -> Reply.None
            is QBlockAction.Send231 -> Reply.Single(
                CoapResponse(CoapCode.CONTINUE, OptionSet.build { qBlock1(BlockOption(action.num, true, body.receiver.sizeExponent)) }),
            )
            is QBlockAction.Send408 -> {
                endpoint.report(EndpointEvent.QBlockRecovery(body.peer, isRequestedByPeer = false, blocks = action.missing))
                Reply.Single(missingBlocks(action.missing), owner = resetOwner(body))
            }
            is QBlockAction.Reject -> Reply.Single(CoapResponse.error(action.code, action.diagnostic))
            is QBlockAction.Deliver ->
                complete(ref, resource, body.key, action.message, checkNotNull(upload.record), limits, body.stream?.answer())
            else -> {
                log.debug { "Ignored a block from ${body.peer}: $action" }
                Reply.None
            }
        }
    }

    /**
     * The body is whole: the handler runs on [assembled], and its response goes on the completing request. One that took
     * the body in pieces has [produced] it already.
     */
    private suspend fun complete(
        ref: QBlockRequest,
        resource: CoapResource,
        key: OperationKey,
        assembled: CoapMessage,
        record: CompletedBody,
        limits: MessageLimits,
        produced: CoapResponse?,
    ): Reply {
        log.debug { "Q-Block1 body of ${ref.request.options.size1} bytes from ${ref.inbound.peer} is done with" }
        val answered = try {
            // A FETCH registration is uploaded with Observe on every block; its token is the completing one's (Figure 14).
            server.respondTo(resource, assembled, ref.inbound, ref.unprotected, key, requestedBlockSize(ref), produced)
        } catch (e: Throwable) {
            locked { if (completed.peek(key, endpoint.now()) === record) completed.remove(key) }
            throw e
        }
        val response = answered.response
        val reply = shape(ref, response, key, limits, answered.observation)
        locked {
            record.response = response
            record.etag = (reply as? Reply.Body)?.body?.etag
            record.completing = ref
            record.observation = answered.observation
        }
        return reply
    }

    /**
     * A block of a completed body, [ref], that asks for the final response again (§4.3). For a FETCH whose upload
     * registered an observer that is still there, the client did not get the response: it goes again on the request
     * that completed the body, whose token the client still holds for the body and the observation's
     * notifications use (§4.3: "the same token as used for the 2.05 (Content) response"), and [ref] gets nothing
     * of its own. The same holds for a 2.03 and an empty 2.05, which are no body: on [ref]'s token, they would have
     * the client take that one for the observation's and reset the notifications. Sent again as a new body, it never
     * replaces the observation's latest body in the cache, which its client's follow-ups need. An observer removed
     * meanwhile gets the response without Observe (RFC 7641 §4.1), which ends the client's observation.
     */
    private suspend fun repeat(ref: QBlockRequest, key: OperationKey, record: CompletedBody, limits: MessageLimits): Reply {
        val registered = record.observation
        val observation = registered?.takeIf { it.isActive }
        val response = checkNotNull(record.response).let { response ->
            val isGone = registered != null && observation == null
            if (isGone) response.withOptions { remove(CoapOptions.OBSERVE.number) } else response
        }
        val target = if (observation != null) checkNotNull(record.completing) else ref
        if (observation != null && !isBody(response)) {
            // It is a notification like the first one: a Reset to it ends the observation (RFC 7641 §3.6).
            respond(target, response.toMessage(target.token), observation)
            return Reply.None
        }
        val etag = record.etag
        if (etag != null && (registered == null || observation != null)) {
            val now = endpoint.now()
            val again = locked {
                val body = served.get(key.withoutETags(), now)?.takeIf { !it.isDropped && it.etag.contentEquals(etag) } ?: return@locked null
                Reply.Body(body, body.sender.restart(now, target).also { schedule(body) }, isNew = false)
            }
            if (again != null) return again
        }
        return shape(target, response, key, limits, repeatOf = observation)
    }

    private fun refuse(peer: Endpoint, limit: Limit): Reply {
        endpoint.report(EndpointEvent.LimitReached(peer, limit))
        log.debug { "Refused a new Q-Block1 body from $peer: $limit" }
        // RFC 7252 §5.9.3.4: Max-Age says when to try again; a body ends at the latest when its ladder does.
        val retry = ceil(timing.nonReceiveTimeout.toDouble(DurationUnit.SECONDS)).toLong()
        return Reply.Single(CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE, "Too many Q-Block bodies").withOptions { maxAge(retry) })
    }

    /** RFC 9177 §5: a 4.08 whose Content-Format 272 payload lists [missing]. */
    private fun missingBlocks(missing: List<Long>): CoapResponse = CoapResponse(
        CoapCode.REQUEST_ENTITY_INCOMPLETE,
        OptionSet.build { contentFormat(ContentFormat.MISSING_BLOCKS_CBOR_SEQ) },
        MissingBlocks.encode(missing),
    )

    /** §4.3: a Reset to a 4.08 shows the client abandoned the body, which is then discarded. */
    private fun resetOwner(body: PartialBody) = DeliveryOwner { _, outcome ->
        if (outcome == DeliveryOutcome.Rejected) {
            launch("discard a Q-Block1 body after a Reset") {
                val actions = locked {
                    if (body.isDropped) return@locked emptyList()
                    body.receiver.onReset(endpoint.now()).also { if (body.receiver.isDiscarded) removePartial(body) }
                }
                executeUpload(body, actions)
            }
        }
    }

    private suspend fun onPartialTimer(body: PartialBody, at: Duration) {
        val actions = locked {
            if (body.isDropped || body.timerAt != at) return
            body.timer = null
            body.timerAt = null
            body.settle(endpoint.now())
            val next = try {
                body.receiver.onTimer(endpoint.now())
            } catch (e: Throwable) {
                // A body whose timer cannot run would stay for good: it goes, and the failure is logged.
                removePartial(body)
                throw e
            }
            next.also { if (body.receiver.isDiscarded) removePartial(body) else schedule(body) }
        }
        executeUpload(body, actions)
    }

    /** What an upload's timer or a Reset asks for: a 4.08 on a request the client still holds, or the end. */
    private suspend fun executeUpload(body: PartialBody, actions: List<QBlockAction<QBlockRequest>>) {
        for (action in actions) {
            when (action) {
                is QBlockAction.Send408 -> {
                    endpoint.report(EndpointEvent.QBlockRecovery(body.peer, isRequestedByPeer = false, blocks = action.missing))
                    respond(action.ref, missingBlocks(action.missing).toMessage(action.ref.token), resetOwner(body))
                }
                is QBlockAction.Discard -> {
                    log.debug { "Dropped a partial Q-Block1 body from ${body.peer}: ${action.reason}" }
                    endpoint.report(EndpointEvent.PartialBodyDropped(body.peer, action.reason))
                }
                else -> log.debug { "Ignored $action of $body" }
            }
        }
    }

    /** Under [lock]. */
    private fun removePartial(body: PartialBody) {
        if (partials[body.key] === body) partials.remove(body.key)
        body.drop()
    }

    // ---------------------------------------------------------------- Q-Block2 (RFC 9177 §4.4)

    private sealed interface Lookup {
        class Found(val body: ServedBody) : Lookup

        data object Missing : Lookup

        /** A follow-up without Request-Tag that fits more than one body (Figure 12). */
        data object Ambiguous : Lookup
    }

    private suspend fun download(ref: QBlockRequest, resource: CoapResource, key: OperationKey, limits: MessageLimits): Reply {
        val request = ref.request
        val single = request.options.qBlock2List.singleOrNull()
        val isWholeBody = single != null && single.number == 0L && single.more
        val isSafe = isSafe(request.code)
        val hasPayload = request.payloadSize > 0
        // §4.7: the follow-ups of a FETCH uploaded with Q-Block1 name it by its Request-Tag and leave its body out,
        // without which the handler would answer another request (RFC 8132 §2).
        val lacksBody = request.code == CoapCode.FETCH && !hasPayload && request.options.requestTags.isNotEmpty()
        if (!isSafe && hasPayload && single?.number != 0L) {
            // §4.1, §4.4: a payload makes it a new request, which asks for the start of its response body.
            return Reply.Single(CoapResponse.error(CoapCode.BAD_REQUEST, "A request with a payload asks for Q-Block2 block 0"))
        }
        // §4.5: a request for a missing block carries no Observe, so one for block 0 with it registers or deregisters.
        val changesObserver = ref.carriesObserve && single?.number == 0L
        val isFollowUp = when {
            // §4.4: 0/M=1 runs a GET or FETCH again; everything else of theirs continues the cached body.
            isSafe -> lacksBody || !(isWholeBody || changesObserver)
            // A payload is a new request of an unsafe method, never a follow-up (§4.4, §4.7: those carry none).
            hasPayload -> false
            // 0/M=1 asks for an unsafe method's body again from the cache only with that body's Request-Tag.
            isWholeBody -> request.options.requestTags.isNotEmpty()
            else -> true
        }
        if (isFollowUp) {
            val now = endpoint.now()
            val reply = locked {
                when (val lookup = find(key.withoutETags(), now, bare = !hasPayload)) {
                    is Lookup.Found -> {
                        val body = lookup.body
                        Reply.Body(body, body.sender.onRequest(now, request, ref).also { schedule(body) }, isNew = false)
                    }
                    Lookup.Ambiguous -> Reply.Single(
                        CoapResponse.error(CoapCode.BAD_REQUEST, "Q-Block2 request fits more than one body: add its Request-Tag"),
                    )
                    // §4.4: a body that is no longer cached cannot be continued without running an unsafe method
                    // again, or a FETCH without its body; an unsafe 0/M=1 whose body is gone is a new request.
                    Lookup.Missing -> if (isWholeBody && !lacksBody || server.canRunAgain(request)) {
                        null
                    } else {
                        Reply.Single(CoapResponse.error(CoapCode.REQUEST_ENTITY_INCOMPLETE, "No response body to continue"))
                    }
                }
            }
            if (reply is Reply.Body) reportRecovery(ref, reply)
            if (reply != null) return reply
        }
        // §4.4: a GET or FETCH runs again, also for a body that is no longer cached, which then has a new ETag;
        // a new request runs, and its body replaces the one cached for the same operation. A registration
        // adds its observer here (RFC 7641 §4.1).
        val answered = server.respondTo(resource, request, ref.inbound, ref.unprotected, key, requestedBlockSize(ref))
        return shape(ref, answered.response, key, limits, answered.observation)
    }

    /**
     * The block size the client of [ref] takes: that of its Q-Block2, else of its own Q-Block1 blocks, which
     * shows what it can take, else [CoapServerConfig.maxBlockSize]; at most that. SZX 7 is never sent: a BERT
     * request is answered in 1024-byte blocks.
     */
    private fun requestedBlockSize(ref: QBlockRequest): Int {
        val options = ref.request.options
        val requested = (options.qBlock2 ?: options.qBlock1)?.takeIf { !it.isBert }?.size ?: config.maxBlockSize
        return minOf(requested, config.maxBlockSize)
    }

    /** RFC 7252 §5.1, RFC 8132 §2: the methods whose handler may run again for a body that is gone. */
    private fun isSafe(code: CoapCode): Boolean = code == CoapCode.GET || code == CoapCode.FETCH

    private fun reportRecovery(ref: QBlockRequest, reply: Reply.Body) {
        val single = ref.request.options.qBlock2List.singleOrNull()
        if (single != null && single.more && (single.number == 0L || timing.sets.isContinue(single.number))) return
        val resent = reply.actions.filterIsInstance<QBlockAction.SendBlock<QBlockTarget>>().filter { it.ref === ref }.map { it.num }
        if (resent.isNotEmpty()) endpoint.report(EndpointEvent.QBlockRecovery(ref.inbound.peer, isRequestedByPeer = true, blocks = resent))
    }

    /**
     * Under [lock]: the body a follow-up request with [key] continues. One that is [bare], without a payload, may have
     * left out the body of its FETCH, and §4.7 (Figure 12) lets the follow-up of a Q-Block1 upload leave out the
     * Request-Tag: it continues the one body it fits, and is refused when it fits more than one.
     */
    private fun find(key: OperationKey, now: Duration, bare: Boolean): Lookup {
        served.prune(now).forEach { it.drop() }
        served.get(key, now)?.let { return Lookup.Found(it) }
        if (!bare) return Lookup.Missing
        val matches = served.entryList.filter { (candidate, _) -> key.mayContinue(candidate) }
        return when (matches.size) {
            0 -> Lookup.Missing
            1 -> served.get(matches.single().first, now)?.let { Lookup.Found(it) } ?: Lookup.Missing
            else -> Lookup.Ambiguous
        }
    }

    /**
     * [response] to [ref], which carried Q-Block1 or Q-Block2: a [ServedBody] when it is a 2.01, 2.02, 2.04 or
     * 2.05 with a payload (§4.4, §4.7), otherwise the response as it is. [observation] is the observer the
     * request registered, whose first notification the response is (RFC 7641 §4.1); [repeatOf] the observer
     * whose registration response this sends again ([repeat]), whose latest body it does not replace in the cache.
     */
    private suspend fun shape(
        ref: QBlockRequest,
        response: CoapResponse,
        key: OperationKey,
        limits: MessageLimits,
        observation: ServerObservation? = null,
        repeatOf: ServerObservation? = null,
    ): Reply {
        if (!isBody(response)) return Reply.Single(response, observation)
        val size = blockSize(response, limits, requestedBlockSize(ref)) ?: run {
            // An error ends the client's observation (RFC 7641 §3.2), so the server keeps no observer either.
            observation?.let { server.observations.remove(it, ObserverRemoved.Reason.ERROR_RESPONSE, "4.13") }
            return Reply.Single(CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE, "The response options leave no room for a block"))
        }
        val mode = BodyMode.of(ref.inbound.message.type, ref.inbound.link.capabilities)
        val now = endpoint.now()
        val evicted = ArrayList<Pair<Endpoint, Limit>>()
        val reply = locked {
            val sender = QBlock2Sender<QBlockTarget>(response.payloadSize, size, mode, timing, timing.drawNonTimeoutRandom(random))
            val body = ServedBody(key.withoutETags(), response, nextETag(), sender, now, observation)
            observation?.let { follow(body, it) }
            // A GET or FETCH body of one block is not kept: asking for it again runs the handler, as cheaply.
            val keeps = !isSafe(ref.request.code) || sender.count > 1
            if (keeps && (repeatOf == null || cachedOf(repeatOf, now) == null)) store(body, now, evicted)
            Reply.Body(body, first(body, ref, now).also { schedule(body) }, isNew = true)
        }
        evicted.forEach { (peer, limit) -> endpoint.report(EndpointEvent.LimitReached(peer, limit)) }
        log.debug { "${response.code} of ${response.payloadSize} bytes to ${ref.inbound.peer} in ${reply.body.sender.count} Q-Block2 blocks of $size" }
        return reply
    }

    private fun isBody(response: CoapResponse): Boolean =
        response.code in BODY_CODES && response.payloadSize > 0 &&
            CoapOptions.BLOCK1.number !in response.options && CoapOptions.BLOCK2.number !in response.options

    /**
     * The largest block of at most [limit] bytes that fits a message within [limits] next to the response's
     * options, a 4-byte ETag, Q-Block2, Size2, Observe, an 8-byte token and the security reserve; null when not
     * even 16 bytes fit.
     */
    private fun blockSize(response: CoapResponse, limits: MessageLimits, limit: Int): Int? {
        val header = CoapResponse(response.code, response.options).withOptions {
            remove(CoapOptions.ETAG.number)
            etag(ByteArray(ETAG_LENGTH))
            qBlock2(BlockOption(BlockOption.MAX_NUMBER, true, 6))
            size2(response.payloadSize.toLong())
            observe(MAX_OBSERVE)
        }
        return Blockwise.fittingBlockSize(limits, header.toMessage(ByteArray(CoapMessage.MAX_TOKEN_LENGTH)), reserve, limit)
    }

    /** Under [lock]: the first blocks of a new body, as [ref]'s Q-Block2 options ask (§4.4). */
    private fun first(body: ServedBody, ref: QBlockRequest, now: Duration): List<QBlockAction<QBlockTarget>> {
        val options = ref.request.options.qBlock2List
        val single = options.singleOrNull()
        val whole = options.isEmpty() || options.any { it.sizeExponent != body.sender.sizeExponent } ||
            (single != null && single.more && (single.number == 0L || timing.sets.isContinue(single.number)))
        return if (whole) body.sender.start(now, ref) else body.sender.onRequest(now, ref.request, ref)
    }

    /**
     * Under [lock]: caches [body] in place of an older one for its operation, within the bounds. Room is made
     * from the bodies used longest ago that are done sending first; none leaving the cache is cut off while
     * it still sends ([retire]).
     */
    private fun store(body: ServedBody, now: Duration, evicted: MutableList<Pair<Endpoint, Limit>>) {
        served.prune(now).forEach { it.drop() }
        served.remove(body.key)?.let { old ->
            // RFC 9177 §4.4: the client gives up an older body of its observation once a newer one comes.
            if (old.observation != null && old.observation === body.observation) end(old, now)
            retire(old, evicted)
        }
        val own = served.entryList.filter { it.first.peer == body.peer }
        if (own.size >= qBlock.maxBodiesPerPeer) {
            retire(checkNotNull(served.remove(idlest(own).key)), evicted)
            evicted += body.peer to Limit.BODIES_PER_PEER
        }
        if (served.size >= qBlock.maxCachedBodies) {
            val victim = checkNotNull(served.remove(idlest(served.entryList).key))
            retire(victim, evicted)
            evicted += victim.peer to Limit.CACHED_BODIES
        }
        served.put(body.key, body, now)
        ensureSweeper()
    }

    /** The body used longest ago among [entries] that is done sending, else the one used longest ago. */
    private fun idlest(entries: List<Pair<OperationKey, ServedBody>>): ServedBody =
        (entries.firstOrNull { !it.second.sender.isSending } ?: entries.first()).second

    /**
     * Under [lock]: [body] has left [served]. One that is done sending goes; one still sending finishes its
     * sets from [sending], where the oldest gives way when it is full.
     */
    private fun retire(body: ServedBody, evicted: MutableList<Pair<Endpoint, Limit>>) {
        if (!body.sender.isSending) {
            body.drop()
            return
        }
        if (sending.size >= qBlock.maxCachedBodies) {
            val oldest = sending.first()
            sending.remove(oldest)
            oldest.drop()
            evicted += oldest.peer to Limit.CACHED_BODIES
        }
        sending += body
    }

    /** Under [lock]: a body of [sending] goes once it has nothing left to send. */
    private fun settle(body: ServedBody) {
        if (!body.sender.isSending && sending.remove(body)) body.drop()
    }

    /** Under [lock]: §4.4 wants an ETag unique for every transmitted body; 4 bytes from a counter with a random start. */
    private fun nextETag(): ByteArray {
        val value = nextETag++
        return ByteArray(ETAG_LENGTH) { (value ushr (24 - 8 * it)).toByte() }
    }

    /**
     * What [send] did for the request that triggered a reply: [challenge], the 4.01 with Echo to send in place of
     * the body (RFC 9175 §2.4 item 3), or else [code], the inner code of the response that went out on that request
     * itself, for [EndpointEvent.RequestCompleted]. That is the body's code for a block, the 4.00 of a refused
     * follow-up (RFC 9177 §4.4), and null when the request got no response of its own: a Continue whose set went
     * on the original request, or one repeated within NON_TIMEOUT_RANDOM.
     */
    class Sent(val challenge: Reply.Single?, val code: CoapCode?)

    /**
     * Sends the blocks of [reply], the answer to [trigger], unless they are a burst that must wait for the
     * client's address to be verified (RFC 9175 §2.4 item 3): then nothing goes out, a new body is forgotten,
     * and the returned [Sent.challenge] goes instead. A burst counts against [trigger] alone, also a Continue's,
     * which is a request of its own; blocks on [trigger]'s own request are recorded there for its later sets.
     */
    suspend fun send(trigger: QBlockRequest, reply: Reply.Body): Sent {
        val body = reply.body
        val blocks = reply.actions.filterIsInstance<QBlockAction.SendBlock<QBlockTarget>>()
        var bytes = 0L
        val mustVerify = blocks.isNotEmpty() &&
            server.mustVerifyAddress(trigger.inbound, trigger.request, trigger.unprotected, isBurst = true) {
                wireBytes(body, blocks).also { bytes = it }
            }
        if (mustVerify) {
            if (reply.isNew) {
                locked {
                    if (served.peek(body.key, endpoint.now()) === body) served.remove(body.key)
                    body.drop()
                }
                // A registration whose response is not sent registers nothing (RFC 7641 §4.1).
                body.observation?.let {
                    server.observations.remove(it, ObserverRemoved.Reason.ERROR_RESPONSE, "address not verified")
                }
            }
            val kept = if (reply.isNew && AddressVerification.isRepeatSensitive(trigger.request.code)) {
                AddressVerification.Withheld(trigger.request, body.response)
            } else {
                null
            }
            return Sent(server.challenge(trigger.inbound.peer, endpoint.now(), kept), null)
        }
        // One reply's blocks all go on one request: the trigger's own, or the original one of a Continue.
        val own = (blocks.firstOrNull()?.ref as? QBlockRequest)?.takeIf { it.inbound === trigger.inbound }
        if (own != null && bytes > 0) locked { own.sentBytes += bytes }
        val code = execute(body, reply.actions, trigger.inbound)
        // A request the body did not answer, such as a Continue whose set went out before, gets no response.
        if (!trigger.inbound.isAnswered) trigger.inbound.finishWithoutResponse()
        settleIfDone(body)
        return Sent(null, code)
    }

    /**
     * Carries out [actions] for [body]. Returns the inner code of the first response that went out on [answering],
     * or null when none did.
     */
    private suspend fun execute(body: ServedBody, actions: List<QBlockAction<QBlockTarget>>, answering: InboundRequest? = null): CoapCode? {
        var answered: CoapCode? = null
        for (action in actions) {
            val sent: Pair<QBlockRequest, CoapCode>? = when (action) {
                is QBlockAction.SendBlock -> when (val target = action.ref) {
                    is QBlockRequest -> {
                        val block = try {
                            body.block(action.num, action.more, target.token, body.observeFor(target))
                        } catch (thrown: Throwable) {
                            unreadable(body, target, action.num, failureOf(thrown))
                            return answered
                        }
                        val isSent = respond(target, block, blockOwner(body, action.num, target))
                        // The rest of the body would be protected with the same context.
                        if (!isSent && endsWithItsContext(body, target, action.num)) return answered
                        if (isSent) target to block.code else null
                    }
                    is NotificationBody -> {
                        notifyBlock(body, target, action.num, action.more)
                        null
                    }
                }
                is QBlockAction.NoResponse -> {
                    (action.ref as? QBlockRequest)?.inbound?.finishWithoutResponse()
                    null
                }
                is QBlockAction.Reject -> (action.ref as? QBlockRequest)?.let { ref ->
                    val refusal = CoapResponse.error(action.code, action.diagnostic).toMessage(ref.token)
                    if (respond(ref, refusal)) ref to refusal.code else null
                }
                else -> {
                    log.debug { "Ignored $action of $body" }
                    null
                }
            }
            if (answered == null && sent != null && answering != null && sent.first.inbound === answering) answered = sent.second
        }
        return answered
    }

    /**
     * Block [num] of [body] cannot be read from its [CoapResponse.source], for [target]: the body stops, and 5.00 tells the
     * client so, which waits no longer for the rest. Its observer goes too (RFC 7641 §3.2).
     */
    private suspend fun unreadable(body: ServedBody, target: QBlockRequest, num: Long, e: Exception) {
        log.error(e) { "Could not read block $num of $body" }
        locked { stop(body, endpoint.now()) }
        respond(target, CoapResponse(CoapCode.INTERNAL_SERVER_ERROR).toMessage(target.token))
        body.observation?.let { server.observations.remove(it, ObserverRemoved.Reason.ERROR_RESPONSE, "5.00") }
    }

    /**
     * How block [num] of [body], sent to [target], went: an acknowledgement sends the next Confirmable one, a
     * Reset or a failure ends the body. For a body of an observation, every block that carries Observe is a
     * notification (RFC 9177 §4.5): a Reset, a failure or such a Confirmable block that is not acknowledged
     * removes the observer too (RFC 7641 §3.6, §4.5). A block that answers a request for missing blocks carries
     * no Observe and is no notification: a Reset to it shows only that its client forgot that request's token,
     * so only what is still queued for that request goes, and the observer and the rest of the body stay.
     */
    private fun blockOwner(body: ServedBody, num: Long, target: QBlockTarget) = DeliveryOwner { _, outcome ->
        val isObserved = body.observation != null
        val event: ((QBlock2Sender<QBlockTarget>, Duration) -> List<QBlockAction<QBlockTarget>>)? = when (outcome) {
            is DeliveryOutcome.Delivered -> { sender, now -> sender.onAcknowledged(now, num) }
            DeliveryOutcome.TimedOut -> { sender, now -> sender.onTimeout(now, num) }
            DeliveryOutcome.Rejected, is DeliveryOutcome.Failed -> { sender, now ->
                log.debug { "Block $num of $body to $target ended with $outcome" }
                if (isObserved) sender.onReset(now, target) else sender.onReset(now)
            }
            DeliveryOutcome.Released, DeliveryOutcome.Sent -> null
        }
        val removal = if (!isObserved || !target.carriesObserve) {
            null
        } else {
            ObservationRegistry.removalFor(outcome)
        }
        if (event != null) {
            launch("continue a Q-Block2 body") {
                step(body, event)
                val observation = body.observation
                if (observation != null && removal != null) {
                    server.observations.remove(observation, removal.first, removal.second)
                }
            }
        }
    }

    private suspend fun step(body: ServedBody, event: (QBlock2Sender<QBlockTarget>, Duration) -> List<QBlockAction<QBlockTarget>>) {
        val actions = locked {
            if (body.isDropped) return
            val now = endpoint.now()
            keepAlive(body, now)
            event(body.sender, now).also {
                schedule(body)
                settle(body)
            }
        }
        execute(body, actions)
        settleIfDone(body)
    }

    private suspend fun onServedTimer(body: ServedBody, at: Duration) {
        val now = endpoint.now()
        val actions = locked {
            if (body.isDropped || body.timerAt != at) return
            body.timer = null
            body.timerAt = null
            keepAlive(body, now)
            body.sender.onTimer(now).also {
                schedule(body)
                settle(body)
            }
        }
        // A later set adds to what the request it answers has had, which must stay within the factor until the
        // address is verified (RFC 9175 §2.4 item 3); beyond, the sets stop, and a Continue is a request of its own.
        // A notification's sets answer no request (see the class comment).
        val blocks = actions.filterIsInstance<QBlockAction.SendBlock<QBlockTarget>>()
        val ref = blocks.firstOrNull()?.ref as? QBlockRequest
        if (ref != null) {
            val before = locked { ref.sentBytes }
            var bytes = 0L
            val mustVerify = server.mustVerifyAddress(ref.inbound, ref.request, ref.unprotected, isBurst = true) {
                bytes = wireBytes(body, blocks)
                before + bytes
            }
            if (mustVerify) {
                log.debug { "Stopped $body: its next set would take ${ref.inbound.peer} beyond the amplification factor" }
                locked {
                    body.sender.onReset(endpoint.now())
                    schedule(body)
                    settle(body)
                }
                settleIfDone(body)
                return
            }
            if (bytes > 0) locked { ref.sentBytes += bytes }
        }
        execute(body, actions)
        settleIfDone(body)
    }

    /**
     * The bytes [blocks] of [body] put on the wire, for the amplification limit, which counts every byte sent
     * to an address, as QUIC does (RFC 9175 §2.4 item 3, RFC 9000 §8.1): a block that goes as a separate
     * Confirmable response counts with the MAX_RETRANSMIT retransmissions an address that never acknowledges
     * gets. Only the first block on a Confirmable request not answered yet is piggybacked.
     */
    private fun wireBytes(body: ServedBody, blocks: List<QBlockAction.SendBlock<QBlockTarget>>): Long {
        val piggybacked = HashSet<InboundRequest>()
        val copies = 1L + endpoint.parameters.maxRetransmit
        return blocks.sumOf { action ->
            val target = action.ref
            val size = body.encodedSize(action.num, action.more, target.token, body.observeFor(target)).toLong()
            val inbound = (target as? QBlockRequest)?.inbound ?: return@sumOf size
            val isConfirmable = inbound.link.capabilities.hasMessageTypes && inbound.message.type == CoapMessageType.CON
            if (isConfirmable && (inbound.isAnswered || !piggybacked.add(inbound))) size * copies else size
        }
    }

    /** Under [lock]: a body that is still sending stays cached as long. */
    private fun keepAlive(body: ServedBody, now: Duration) {
        if (served.peek(body.key, now) === body) served.get(body.key, now)
    }

    // ---------------------------------------------------------------- Observe (RFC 7641, RFC 9177 §4.5)

    /**
     * [response], a notification of [observation] of [type] (RFC 7641 §4.2), as a Q-Block2 body on the
     * observation's token (RFC 9177 §4.5). Returns null once its first blocks went out; otherwise the response
     * to send as one message: the response itself when it is no body, or a 4.13 when not even a block of 16
     * bytes fits next to its options. Its later sets go out NON_TIMEOUT_RANDOM apart or on Continues, and
     * requests for its missing blocks find it under the registration's operation, where it replaces the
     * observation's older body and ends whatever that still had to send (§4.4). A Non-confirmable body first
     * takes the lease of one NSTART slot towards the client, which may wait (RFC 7641 §4.5.1, RFC 9177 §7.2);
     * an observer removed or replaced meanwhile gets nothing (RFC 7641 §3.6).
     */
    suspend fun notify(
        observation: ServerObservation,
        type: CoapMessageType,
        response: CoapResponse,
        limits: MessageLimits,
    ): CoapResponse? {
        if (!isBody(response)) return response
        val requested = checkNotNull(observation.qBlockSize) { "$observation was not registered with Q-Block" }
        val size = blockSize(response, limits, requested)
            ?: return CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE, "The notification options leave no room for a block")
        val mode = BodyMode.of(type, observation.link.capabilities)
        val nonTimeoutRandom = locked { timing.drawNonTimeoutRandom(random) }
        val lease = if (mode == BodyMode.NON) endpoint.leaseBody(observation.peer, response.payloadSize, nonTimeoutRandom) else null
        val target = NotificationBody(observation, type, lease)
        val evicted = ArrayList<Pair<Endpoint, Limit>>()
        val started = try {
            locked {
                // Checked under the lock that stop() takes after the observation was deactivated.
                if (!observation.isActive) return@locked null
                val now = endpoint.now()
                // No request to piggyback block 0 on: every block goes in a message of its own.
                val sender = QBlock2Sender<QBlockTarget>(
                    response.payloadSize, size, mode, timing, nonTimeoutRandom, firstBlockPiggybacked = false,
                )
                val body = ServedBody(observation.operationKey.withoutETags(), response, nextETag(), sender, now, observation, target)
                bodiesOf(observation).forEach { older -> end(older, now) }
                follow(body, observation)
                // A body of one block is not kept: asking for it again runs the handler, as cheaply.
                if (sender.count > 1) store(body, now, evicted)
                body to sender.start(now, target).also { schedule(body) }
            }
        } catch (e: Throwable) {
            lease?.let { endpoint.releaseBody(it) }
            throw e
        }
        if (started == null) {
            lease?.let { endpoint.releaseBody(it) }
            log.debug { "No notification body for $observation: the observer is gone" }
            return null
        }
        val (body, actions) = started
        evicted.forEach { (peer, limit) -> endpoint.report(EndpointEvent.LimitReached(peer, limit)) }
        log.debug {
            "Notification of ${response.payloadSize} bytes to ${observation.peer} in ${body.sender.count} Q-Block2 blocks of $size, $type"
        }
        execute(body, actions)
        settleIfDone(body)
        return null
    }

    /** Sends block [num] of the notification [body] in a message of its own on the observation's token (RFC 7641 §4.2). */
    private suspend fun notifyBlock(body: ServedBody, target: NotificationBody, num: Long, more: Boolean) {
        val observation = target.observation
        try {
            val message = body.block(num, more, observation.token, body.observeFor(target))
            // Null when the security context went meanwhile, which removed the observer and so stopped the body.
            val outgoing = server.protect(observation, message) ?: return
            val owner = blockOwner(body, num, target)
            observation.link.notify(outgoing, target.type == CoapMessageType.CON, owner, slotHold = null)
        } catch (e: CoapException) {
            if (e.reason != CoapException.Reason.IDENTIFIERS_EXHAUSTED) return failed(body, observation, num, e)
            // A bound of the endpoint refused the block (RFC 7252 §11.3): the body sends nothing more by itself, its
            // client may still ask for what it misses (§4.4), and the observer stays for the next body.
            locked { stop(body, endpoint.now()) }
            observation.refused(e)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            failed(body, observation, num, e)
        }
    }

    /**
     * Whether block [num] of [body] was not sent to [target] because the security context of that request is gone,
     * which stops the body and ends its observation, if it has one.
     */
    private suspend fun endsWithItsContext(body: ServedBody, target: QBlockRequest, num: Long): Boolean {
        val observation = body.observation
        if (observation == null) {
            val isGone = try {
                target.unprotected?.isCurrent() == false
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                log.warn { "Could not ask whether the security context of $body is in force: ${e.message}" }
                true
            }
            if (isGone) locked { stop(body, endpoint.now()) }
            return isGone
        }
        return try {
            server.endIfContextGone(observation)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            failed(body, observation, num, e)
            true
        }
    }

    /**
     * The security layer, its sequence-number store or the messaging layer failed on block [num] of [body]: the
     * observer goes.
     */
    private suspend fun failed(body: ServedBody, observation: ServerObservation, num: Long, e: Exception) {
        logUnsent(observation.link, e) { "Could not send block $num of a notification to ${observation.peer}" }
        locked { stop(body, endpoint.now()) }
        server.observations.remove(observation, ObserverRemoved.Reason.FAILED, "notification failed: ${e.message}")
    }

    /**
     * Stops the bodies of [observation], whose observer was removed or replaced (RFC 7641 §3.6): nothing more of
     * them goes out, and their leases are given back. The bodies are those the server still holds, cached or
     * still sending; one of a single block is out already.
     */
    suspend fun stop(observation: ServerObservation) {
        if (observation.qBlockSize == null) return
        locked {
            val now = endpoint.now()
            bodiesOf(observation).forEach { stop(it, now) }
        }
    }

    /** Under [lock]: [body] sends nothing more, and is done. */
    private fun stop(body: ServedBody, now: Duration) {
        if (!body.isDropped) end(body, now)
        body.markDone()
    }

    /** Under [lock]: the bodies of [observation] the server holds, cached or still sending. */
    private fun bodiesOf(observation: ServerObservation): List<ServedBody> =
        (served.entryList.map { it.second } + sending).filter { it.observation === observation && !it.isDropped }

    /** Under [lock]: the body of [observation] cached for its client's follow-ups, if one is. */
    private fun cachedOf(observation: ServerObservation, now: Duration): ServedBody? =
        served.peek(observation.operationKey.withoutETags(), now)?.takeIf { it.observation === observation }

    /** Under [lock]: [body] sends nothing more by itself, but stays cached for what its client asks. */
    private fun end(body: ServedBody, now: Duration) {
        body.sender.onReset(now)
        schedule(body)
        settle(body)
    }

    /**
     * Under [lock]: [body] is now the outstanding notification of [observation], which keeps an [OutstandingBody]
     * of it and learns when it is settled ([OutstandingBody.isSettled]): then its lease goes back, and a change
     * meanwhile sends the next body. Nothing the observation keeps refers to the body, which goes once it leaves
     * the cache.
     */
    private fun follow(body: ServedBody, observation: ServerObservation) {
        val outstanding = OutstandingBody(body.sender.mode, body.startedAt)
        val lease = body.notification?.lease
        body.onDone = {
            outstanding.markDone()
            // In the endpoint's scope, so that a lease is given back also when the server stops on a shared endpoint.
            endpoint.launchGuarded("settle a notification of ${observation.resource.path}") {
                settled(outstanding, lease, observation)
            }
        }
        observation.latest = outstanding
    }

    private suspend fun settled(body: OutstandingBody, lease: BodyLease?, observation: ServerObservation) {
        try {
            // A Non-confirmable body keeps its slot as long as a single Non-confirmable notification would.
            if (body.mode == BodyMode.NON) {
                delay(body.startedAt + config.nonConfirmableNotificationInterval - endpoint.now())
            }
        } finally {
            withContext(NonCancellable) { lease?.let { endpoint.releaseBody(it) } }
        }
        observation.onBodySettled(body)
    }

    /**
     * A body of an observation is done once every block went out (Confirmable ones acknowledged), it stopped, or the
     * registration asked only for some of its blocks and got them: waiting for the client to ask for the others would
     * keep every later notification back, for ever if it does not (RFC 7641 §4.5).
     */
    private suspend fun settleIfDone(body: ServedBody) {
        if (body.observation == null || body.isDone) return
        locked { if (body.sender.isStopped || body.sender.hasSentAll || body.sender.isAnsweredInPart) body.markDone() }
    }

    // ---------------------------------------------------------------- timers and teardown

    /** Under [lock]. */
    private fun schedule(body: PartialBody) = arm(body, body.receiver.nextDeadline()) { onPartialTimer(body, it) }

    /** Under [lock]. */
    private fun schedule(body: ServedBody) = arm(body, body.sender.nextDeadline()) { onServedTimer(body, it) }

    /** Under [lock]: one timer coroutine per body, for its state machine's next deadline. */
    private fun arm(body: TimedBody, deadline: Duration?, fire: suspend (Duration) -> Unit) {
        if (body.isDropped || (deadline == body.timerAt && body.timer != null)) return
        body.timer?.cancel()
        body.timerAt = deadline
        body.timer = deadline?.let { at ->
            launch("run a Q-Block timer") {
                delay(at - endpoint.now())
                fire(at)
            }
        }
    }

    /** Under [lock]: one coroutine drops cached bodies and records once they expire, then ends. */
    private fun ensureSweeper() {
        if (sweeper == null) sweeper = launch("expire Q-Block bodies") { sweep() }
    }

    private suspend fun sweep() {
        while (true) {
            val next = locked {
                val now = endpoint.now()
                served.prune(now).forEach { it.drop() }
                completed.prune(now)
                listOfNotNull(served.earliestExpiry, completed.earliestExpiry).minOrNull().also { if (it == null) sweeper = null }
            } ?: return
            delay(next - endpoint.now())
        }
    }

    /** The session or connection of [peer] ended (RFC 7252 §9.1.1, RFC 8323 §7.4): its bodies and timers go. */
    suspend fun forget(peer: Endpoint) {
        val dropped = locked {
            val uploads = partials.values.filter { it.peer == peer }
            uploads.forEach { removePartial(it) }
            served.removeAll { it.peer == peer }.forEach { it.drop() }
            sending.filter { it.peer == peer }.forEach {
                sending.remove(it)
                it.drop()
            }
            completed.removeAll { it.peer == peer }
            if (served.size == 0 && completed.size == 0) {
                sweeper?.cancel()
                sweeper = null
            }
            uploads.size
        }
        repeat(dropped) { endpoint.report(EndpointEvent.PartialBodyDropped(peer, "the session ended")) }
    }

    /** The server stopped: every body and timer goes. */
    suspend fun close() {
        locked {
            partials.values.forEach { it.drop() }
            partials.clear()
            served.removeAll { true }.forEach { it.drop() }
            sending.forEach { it.drop() }
            sending.clear()
            completed.removeAll { true }
            sweeper?.cancel()
            sweeper = null
        }
    }

    /**
     * What the server holds, for tests: [partialBytes] is the payload the partial bodies hold, [sendingBodies]
     * the bodies that left the cache but still send.
     */
    class State(
        val partialBodies: Int,
        val partialBytes: Long,
        val servedBodies: Int,
        val sendingBodies: Int,
        val completedBodies: Int,
        val timers: Int,
    ) {
        val isEmpty: Boolean
            get() = partialBodies == 0 && servedBodies == 0 && sendingBodies == 0 && completedBodies == 0 && timers == 0

        override fun toString(): String =
            "State(partialBodies=$partialBodies, partialBytes=$partialBytes, servedBodies=$servedBodies, " +
                "sendingBodies=$sendingBodies, completedBodies=$completedBodies, timers=$timers)"
    }

    suspend fun state(): State = locked {
        val bodies = partials.values + served.entryList.map { it.second } + sending
        State(
            partials.size,
            partials.values.sumOf { it.heldBytes },
            served.size,
            sending.size,
            completed.size,
            bodies.count { it.timer?.isActive == true } + (if (sweeper?.isActive == true) 1 else 0),
        )
    }

    /** Sends [message] in answer to [ref]; false, logged, when protecting or sending it failed. */
    private suspend fun respond(ref: QBlockRequest, message: CoapMessage, owner: DeliveryOwner? = null): Boolean {
        try {
            ref.inbound.respond(ref.unprotected?.protectResponse(message) ?: message, owner)
            return true
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            logUnsent(ref.inbound.link, e) { "Could not send ${message.code} to ${ref.inbound.peer}" }
            return false
        }
    }

    /** Logs that a block was not sent on [link] because of [failure]: a warning, unless [isPeersDoing]. */
    private inline fun logUnsent(link: PeerLink, failure: Exception, text: () -> String) {
        if (link.isPeersDoing(failure)) log.debug { "${text()}: ${failure.message}" } else log.warn { "${text()}: ${failure.message}" }
    }

    private fun launch(name: String, block: suspend () -> Unit): Job = scope.launch(CoroutineName(name)) {
        try {
            block()
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.error(e) { "Q-Block: failed to $name" }
        }
    }

    companion object {
        /** Whether [options] carry Q-Block1 or Q-Block2 (RFC 9177 §4.2). */
        fun carriesQBlock(options: OptionSet): Boolean =
            CoapOptions.Q_BLOCK1.number in options || CoapOptions.Q_BLOCK2.number in options

        /** §4.4: the responses whose payload is a body sent with Q-Block2. */
        private val BODY_CODES = setOf(CoapCode.CREATED, CoapCode.DELETED, CoapCode.CHANGED, CoapCode.CONTENT)

        private const val ETAG_LENGTH = 4

        /** The largest Observe value, 3 bytes, which every block of a body of an observation carries (§4.5). */
        private const val MAX_OBSERVE = 0xFFFFFFL
    }
}
