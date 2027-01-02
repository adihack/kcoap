package dev.kcoap.coap.server

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.coap.stack.EndpointEvent.SecurityRejected
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.coap.stack.PeerLink
import dev.kcoap.coap.stack.RequestHandler
import dev.kcoap.coap.stack.failureOf
import dev.kcoap.coap.stack.isOnSecureChannel
import dev.kcoap.coap.stack.isPeersDoing
import dev.kcoap.coap.stack.unrecognizedCritical
import dev.kcoap.log.LogTags
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * A CoAP server: routes requests on a [CoapEndpoint] to a tree of [CoapResource]s.
 *
 * For each request, in the order of RFC 8613 Figure 1:
 * 1. message security verifies and decrypts it ([CoapServerConfig.security]); a failure is answered
 *    unprotected with Max-Age 0 (RFC 8613 §8.2), a freshness challenge replaces the response. A protected request
 *    that a proxy cut into blocks is put together first, up to [CoapEndpointConfig.maxUnfragmentedSize] bytes
 *    (RFC 8613 §4.1.3.4.2, §8.2.1);
 * 2. the [AccessPolicy] of the resource decides whether the request may be served, before any work for it
 *    (ADR 0008): a refusal is a 4.01, or a 4.03 to a request message security authenticated, and a path
 *    that does not exist is answered as its nearest existing ancestor would refuse it, so protected names do
 *    not leak; then Proxy-Uri and Proxy-Scheme get 5.05 (RFC 7252 §5.10.2), unknown paths 4.04, and
 *    unrecognized critical options 4.02 with a diagnostic, or a silent rejection for Non-confirmable requests
 *    (RFC 7252 §5.4.1);
 * 3. where [CoapResource.freshness] asks for fresh requests, one without a fresh Echo value is answered with 4.01 and
 *    such a value (RFC 9175 §2.3) before anything keeps state for it or acts on it, and Q-Block counts as off;
 * 4. Block1 bodies are assembled (RFC 7959 §2.5) and Observe registrations recorded (RFC 7641 §4.1), keyed
 *    by client endpoint, token and message-security identity, so one identity cannot replace or cancel
 *    another's registration; with
 *    [CoapServerConfig.qBlock] on, requests carrying Q-Block1 or Q-Block2 go to the Q-Block layer instead
 *    (RFC 9177), which assembles uploads from bursts and sends response bodies in them;
 * 5. the resource's handler runs; a GET or FETCH that names the ETag of its 2.05 response gets 2.03 Valid
 *    without the body instead, and so does a notification of an observation registered with that ETag (RFC 7252
 *    §5.10.6.2, RFC 7641 §4.3.2); large responses go out in Block2 blocks (RFC 7959 §2.4), or in Q-Block2
 *    blocks when the request carried Q-Block (RFC 9177 §4.4);
 * 6. the response is protected with the request's security context and sent, piggybacked when it is
 *    ready in time, otherwise separately (RFC 7252 §5.2). No-Response (RFC 7967) suppresses it. A
 *    response that [CoapServerConfig.amplification] holds back from a client whose address is not yet
 *    verified is replaced by a 4.01 Unauthorized with an Echo option, piggybacked or Non-confirmable
 *    (RFC 9175 §2.4 item 3, §2.6); a separate response to such an address is Non-confirmable too.
 *
 * The pipeline is one failure boundary: whatever throws in it, a resource handler, the security layer, an
 * application callback behind it (a context repository, a sequence-number store) or the sending, the
 * client gets an answer instead of a timeout, and nothing escapes to the application's exception handler.
 * A security failure is answered as the security layer says (RFC 8613 §8.2), anything else with an
 * unprotected 5.00 Internal Server Error with Max-Age 0. A failure while sending a notification removes
 * that observer, unless a bound of the endpoint refused it (RFC 7252 §11.3): then the latest state goes later
 * (RFC 7641 §4.5). When even the 5.00 cannot be sent, the failure is logged.
 *
 * Every request the server processes ends in an [EndpointEvent.RequestCompleted] to the endpoint's event listener,
 * with its inner method and response code, the resource it named and how long it took, and one that message
 * security stopped, or that was not fresh, also in an [EndpointEvent.SecurityRejected]. Requests the endpoint
 * answers before they reach the server have none: a duplicate answered from the deduplication cache (RFC 7252
 * §4.5), one after [close], and one refused with 5.03 because [CoapEndpointConfig.maxConcurrentRequests] handlers
 * run, which [EndpointEvent.LimitReached] with `CONCURRENT_REQUESTS` counts instead. What a peer sent wrong is
 * logged once, at DEBUG and without a stack trace; what the server could not handle, such as a failing handler, at
 * ERROR.
 *
 * The server is safe to use from any number of coroutines. Its handlers run on the endpoint's scope, one
 * coroutine per request, and [close] cancels those still running.
 *
 * Block-wise state is kept per peer [Endpoint] and per message-security identity, compared with
 * `equals`, so blocks of different security contexts never mix: a [CoapServerConfig.security]
 * implementation should return equal [dev.kcoap.coap.security.SecurityIdentity] objects for requests of
 * one context, otherwise its Block1 transfers end in 4.08.
 *
 * ```
 * val server = CoapServer(KtorUdpTransport.bind(port = 5683), scope) {
 *     resource("hello") { get { CoapResponse.content("Hello, ${peer}") } }
 * }
 * ```
 */
public class CoapServer private constructor(
    public val endpoint: CoapEndpoint,
    public val config: CoapServerConfig,
    private val ownsEndpoint: Boolean,
    routes: ResourceBuilder.() -> Unit,
) {
    /** Serves on an existing [endpoint], which a [dev.kcoap.coap.client.CoapClient] may share. */
    public constructor(
        endpoint: CoapEndpoint,
        config: CoapServerConfig = CoapServerConfig(),
        routes: ResourceBuilder.() -> Unit = {},
    ) : this(endpoint, config, false, routes)

    /** Serves on a new endpoint over [transport]; [close] closes both. */
    public constructor(
        transport: DatagramTransport,
        scope: CoroutineScope,
        config: CoapServerConfig = CoapServerConfig(),
        endpointConfig: CoapEndpointConfig = CoapEndpointConfig.Default,
        routes: ResourceBuilder.() -> Unit = {},
    ) : this(CoapEndpoint(transport, scope, endpointConfig), config, true, routes)

    /**
     * Serves CoAP over reliable transports (RFC 8323) on the connections [listeners] accept, such as TCP
     * and WebSocket listeners, on a new endpoint; [close] closes it and the listeners.
     */
    public constructor(
        listeners: List<ConnectionListener>,
        scope: CoroutineScope,
        config: CoapServerConfig = CoapServerConfig(),
        endpointConfig: CoapEndpointConfig = CoapEndpointConfig.Default,
        routes: ResourceBuilder.() -> Unit = {},
    ) : this(CoapEndpoint(scope, endpointConfig, listeners = listeners), config, true, routes)

    internal val log = endpoint.config.loggerFactory.logger(LogTags.COAP_SERVER)
    private val rootResource = DslResource("")
    internal val observations = ObservationRegistry(this)
    private val entityTags = EntityTags.random()

    /** Tells [expireWhatIsKept] that there is something again. */
    private val keptSignal = Channel<Unit>(Channel.CONFLATED)
    private val verifiedTransfers = blockwiseServer()

    /**
     * The transfers of clients that nothing verified, on a server with message security: those with its public
     * resources, such as the one for EDHOC. Anyone can start them, also from forged addresses, so they have places of
     * their own and take none from verified clients.
     */
    private val openTransfers = if (config.security == null) verifiedTransfers else blockwiseServer()

    /**
     * Those of requests that a proxy forwards for clients whose address may be forged ([ProxiedResource.isUnverified]).
     * Such a client is not asked for it when it writes an OSCORE option into its request, so anyone can start them here
     * too, whatever the server does about its own resources.
     */
    private val unverifiedTransfers = if (config.proxy == null) openTransfers else blockwiseServer()
    private val allTransfers = setOf(verifiedTransfers, openTransfers, unverifiedTransfers)

    private fun blockwiseServer() = BlockwiseServer(
        config, endpoint.parameters.exchangeLifetime, entityTags, { keptSignal.trySend(Unit) },
    ) { peer ->
        endpoint.report(EndpointEvent.LimitReached(peer, EndpointEvent.LimitReached.Limit.BLOCKWISE_TRANSFERS))
    }

    /** Whether nothing verified the client on [link], whose request message security verified as [unprotected]. */
    internal fun isStranger(unprotected: UnprotectedRequest?, link: PeerLink): Boolean =
        unprotected == null && link.peerIdentity == PeerIdentity.None

    /**
     * Where the transfers with [resource] are of a client on [link], whose request message security verified as
     * [unprotected].
     */
    private fun transfersOf(
        unprotected: UnprotectedRequest?,
        link: PeerLink,
        resource: CoapResource?,
    ): BlockwiseServer = when {
        (resource as? ProxiedResource)?.isUnverified == true -> unverifiedTransfers
        isStranger(unprotected, link) -> openTransfers
        else -> verifiedTransfers
    }

    /** Protected requests that a proxy sent in blocks (RFC 8613 §4.1.3.4.2). */
    private val outerBlocks = OuterBlocks(
        config, endpoint.config.maxUnfragmentedSize, endpoint.parameters.exchangeLifetime, entityTags, endpoint::now,
        { keptSignal.trySend(Unit) },
    ) { peer ->
        endpoint.report(EndpointEvent.LimitReached(peer, EndpointEvent.LimitReached.Limit.BLOCKWISE_TRANSFERS))
    }
    internal val addressVerification = AddressVerification(config, endpoint.parameters.exchangeLifetime, endpoint::report)
    private val reserve = if (config.security != null) config.securityReserve else 0

    /** The parent of this server's request coroutines, so [close] stops them on a shared endpoint too. */
    private val handlers = SupervisorJob(endpoint.scope.coroutineContext[Job])

    /** What [CoapServerConfig.proxy] makes of requests for other servers, or null without it. */
    private val proxying = config.proxy?.let { ForwardProxying(this, it, handlers) }

    /** Q-Block bodies (RFC 9177), when [CoapServerConfig.qBlock] is on. */
    internal val qBlock = QBlockServer(this, endpoint, config, handlers)

    /** Those of clients that nothing verified, apart for the reason of [openTransfers]. */
    internal val openQBlock = if (config.security == null) qBlock else QBlockServer(this, endpoint, config, handlers)
    private val allQBlock = setOf(qBlock, openQBlock)

    /** Where the Q-Block bodies of a client on [link] are, whose request message security verified as [unprotected]. */
    internal fun qBlockOf(unprotected: UnprotectedRequest?, link: PeerLink): QBlockServer =
        if (isStranger(unprotected, link)) openQBlock else qBlock

    /** The root of the resource tree; requests to "/" go to its handlers. */
    public val root: CoapResource get() = rootResource

    /** What [endpoint] calls. */
    private val requestHandler = object : RequestHandler {
        override val context: CoroutineContext get() = handlers

        override suspend fun handle(request: InboundRequest) = process(request)

        override suspend fun onSessionEnded(peer: Endpoint) {
            proxying?.forget(peer)
            observations.sessionEnded(peer)
            allTransfers.forEach { it.forget(peer) }
            outerBlocks.forget(peer)
            allQBlock.forEach { it.forget(peer) }
        }

        override suspend fun onEndpointClosed() {
            stop()
        }
    }

    init {
        rootResource.server = this
        ResourceBuilder(rootResource).routes()
        if (config.wellKnownCore) {
            val container = rootResource.child(WellKnownCore.CONTAINER) ?: rootResource.add(DslResource(WellKnownCore.CONTAINER))
            // A /.well-known/core the application defined itself takes precedence.
            if (container.child(WellKnownCore.NAME) == null) container.add(WellKnownCore(this))
        }
        check(endpoint.serveWith(requestHandler)) { "$endpoint already has a server" }
        if (config.qBlock.isEnabled) {
            // RFC 9177 §11 does not recommend Q-Block in NoSec mode, which requests without OSCORE use, also on a
            // server with message security (it answers them unprotected).
            val who = if (config.security == null) "without message security" else "also for requests without message security"
            log.warn {
                "Q-Block (RFC 9177) is on $who, which RFC 9177 §11 does not recommend: bursts go to " +
                    "unauthenticated clients once their address is verified (${config.amplification})"
            }
        }
        CoroutineScope(endpoint.scope.coroutineContext + handlers).launch(CoroutineName("coap-server-expiry")) { expireWhatIsKept() }
        // Only now, with the resources and the handler in place, does the endpoint start receiving.
        endpoint.attach()
        log.info { "Server started on $endpoint" }
    }

    /** Adds [resource] below the root. */
    public fun add(resource: CoapResource): CoapResource = rootResource.add(resource)

    /**
     * How much the server holds now: observers, and Block-wise and Q-Block bodies in progress ([ServerStats]).
     * Reading takes no lock, so a metrics library may poll it as often as it likes, from any thread; what its
     * endpoint holds is [CoapEndpoint.stats].
     */
    public fun stats(): ServerStats = ServerStats(
        observers = observations.size,
        block1Transfers = allTransfers.sumOf { it.uploadCount } + outerBlocks.uploadCount,
        block2Transfers = allTransfers.sumOf { it.representationCount } + outerBlocks.responseCount,
        qBlock1Bodies = allQBlock.sumOf { it.partialBodyCount },
        qBlock2Bodies = allQBlock.sumOf { it.servedBodyCount },
        proxiedExchanges = proxying?.exchangeCount ?: 0,
        proxiedObservations = proxying?.observationCount ?: 0,
    )

    /**
     * Asks for every observation whether it may go on, now instead of at its next notification: whether the security
     * context of its registration is still in force, and whether the [AccessPolicy] of its resource still permits it.
     * One that may not ends: with a last 4.01, 4.03 or 4.04 (RFC 7641 §4.2), or without a message when its context is
     * gone. The others notice nothing.
     *
     * A client that lost its right gets no new value with or without this. It is for observations of resources that
     * rarely change, which would stay in the list and count against [CoapServerConfig.maxObserversPerPeer] until then,
     * and for telling a client: withdraw its right in the policy, call this, and remove its context afterwards. The
     * call returns at once, also in a handler or a policy, and the observations end in the background, each with an
     * [EndpointEvent.ObserverRemoved]: a context that goes before that leaves its client without the last message. A
     * registration whose handler still runs is no observation yet, so one that was permitted just before is asked for
     * at its first notification, or at the next call.
     */
    public fun recheckObservations() {
        observations.recheck()
    }

    /**
     * Stops serving: requests from now on are rejected as if there were no server, the handlers still
     * running are cancelled, and observers are dropped silently. A request on a connection whose handler
     * was cancelled before it answered gets 5.03 Service Unavailable, since RFC 8323 §3.3 has every
     * request on a connection answered. Closes the endpoint too if the server created it. A server also
     * stops when its endpoint closes.
     *
     * Runs to the end even in a cancelled coroutine, such as that of a handler which closes its own server.
     */
    public suspend fun close(): Unit = withContext(NonCancellable) {
        endpoint.stopServing(requestHandler)
        stop()
        if (ownsEndpoint) endpoint.close()
        log.info { "Server stopped" }
    }

    /** Cancels the handlers, not joined (one of them may be the caller), and takes no observers any more. */
    private suspend fun stop() {
        handlers.cancel()
        observations.close()
        allQBlock.forEach { it.close() }
    }

    /**
     * Drops the bodies of block-wise transfers, and the responses held back from unverified addresses, when they expire.
     * Their caches look for expired entries only when they take the next one, which on a server that went quiet may
     * never come. All these have one lifetime, so what is kept meanwhile expires after what this waits for, give or take
     * the time its handler took.
     */
    private suspend fun expireWhatIsKept() {
        while (true) {
            val now = endpoint.now()
            val next = (allTransfers.map { it.expire(now) } + outerBlocks.expire(now) + addressVerification.expire(now))
                .filterNotNull().minOrNull()
            if (next == null) keptSignal.receive() else delay(next - now)
        }
    }

    // ---------------------------------------------------------------- the request pipeline

    private suspend fun process(inbound: InboundRequest) {
        val started = endpoint.now()
        val security = config.security
        if (proxying != null && !isLocal(proxying, inbound, started)) return
        if (security != null && OuterBlocks.areIn(inbound.message.options) && !isWhole(inbound, started)) return
        val unprotected = if (security == null) {
            null
        } else {
            try {
                security.unprotectRequest(inbound.message, inbound.peer)
            } catch (e: MessageSecurityException) {
                // A peer's input that message security refused: logged once, at DEBUG, and reported.
                log.debug { "Rejected a protected request from ${inbound.peer}: ${e.message}" }
                // Nothing acted on it, so a duplicate may be processed again (RFC 7252 §4.5).
                inbound.isRepeatable = true
                val error = securityError(e)
                val answer = answerUnprotected(inbound, error)
                endpoint.report(EndpointEvent.SecurityRejected(inbound.peer, SecurityRejected.Reason.VERIFICATION_FAILED, error.code, e))
                completed(inbound, inbound.message.code, null, null, answer, started)
                return
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                // An application callback behind the security layer failed, such as a context repository.
                log.error(e) { "The security layer failed on a request from ${inbound.peer}" }
                inbound.isRepeatable = true
                completed(inbound, inbound.message.code, null, null, answerUnprotected(inbound, internalError()), started)
                return
            }
        }
        val request = unprotected?.message ?: inbound.message
        val challenge = unprotected?.challenge
        if (unprotected != null && challenge != null) {
            // RFC 8613 Appendix B.1.2 and B.2: the security layer answers instead of the resource. It recorded nothing, so
            // a copy is answered like this again. One recorded request must not fill the deduplication cache for others.
            inbound.isRepeatable = true
            log.debug { "Security challenge ${challenge.code} for ${inbound.peer}" }
            endpoint.report(EndpointEvent.SecurityRejected(inbound.peer, SecurityRejected.Reason.FRESHNESS_CHALLENGE, challenge.code))
            val answer = try {
                inbound.respond(unprotected.protectResponse(challenge.toBuilder().apply { token = request.token }.build()))
                Answer(challenge.code)
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                logUnsent(inbound, e) { "Could not send the security challenge to ${inbound.peer}" }
                answerUnprotected(inbound, internalError())
            }
            completed(inbound, request.code, null, unprotected.identity, answer, started)
            return
        }
        inbound.isVerified = unprotected != null
        var resource: CoapResource? = null
        val reply = try {
            val target = lookUp(request.options.uriPath)
            resource = target.resource
            answer(inbound, request, unprotected, target)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.error(e) { "Failed to answer ${describe(request, unprotected)}" }
            Reply.Single(CoapResponse(CoapCode.INTERNAL_SERVER_ERROR))
        }
        conclude(inbound, request, unprotected, reply, request.options.uriPath.takeIf { resource != null }, started)
    }

    /** Sends [reply] to [request], which named the resource at [path] if any, and reports it. */
    private suspend fun conclude(
        inbound: InboundRequest,
        request: CoapMessage,
        unprotected: UnprotectedRequest?,
        reply: Reply?,
        path: List<String>?,
        started: Duration,
    ) {
        val answer = try {
            // Null when the request was rejected without a response (RFC 7252 §5.4.1).
            if (reply == null) Answer.NONE else send(inbound, request, unprotected, reply)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            // What the wire showed only: the path and the method of a protected request are encrypted (RFC 8613 §4.1).
            log.error(e) { "Failed to send the answer to ${inbound.message.code} from ${inbound.peer}" }
            if (inbound.isAnswered) Answer.NONE else answerUnprotected(inbound, internalError())
        }
        completed(inbound, request.code, path, unprotected?.identity, answer, started)
    }

    /**
     * Whether [inbound] is for this server itself; if not, its answer is sent when this returns. Asked before message
     * security and the outer blocks, which are the ones of the server that a request is for.
     */
    private suspend fun isLocal(proxying: ForwardProxying, inbound: InboundRequest, started: Duration): Boolean {
        var forwarded: ProxiedResource? = null
        val reply = try {
            when (val route = proxying.route(inbound)) {
                is ForwardProxying.Route.Local -> {
                    route.message?.let { inbound.readAs(it) }
                    return true
                }
                is ForwardProxying.Route.Refused -> {
                    // Nothing acted on it, so a duplicate may be processed again (RFC 7252 §4.5).
                    inbound.isRepeatable = true
                    route.reply
                }
                is ForwardProxying.Route.Forward -> {
                    forwarded = route.resource
                    inbound.isProtectedForAnother = route.resource.request.hasOscore
                    forwarded(inbound, route.resource)
                }
            }
        } catch (thrown: Throwable) {
            withContext(NonCancellable) { forwarded?.onUnobserved() }
            val e = failureOf(thrown)
            log.error(e) { "Failed to answer a request to the proxy from ${inbound.peer}" }
            Reply.Single(internalError())
        }
        if (reply.observation == null) forwarded?.onUnobserved()
        // Looked up before the client has the answer, after which it may use the token for something else.
        val deregistered = forwarded?.let { proxying.deregisteredBy(inbound.message, it) }
        if (deregistered == null) forwarded?.let { proxying.overtake(inbound, it) }
        conclude(inbound, inbound.message, null, reply, null, started)
        deregistered?.let { proxying.settle(it) }
        return false
    }

    /**
     * The reply to the request that a proxy forwards as [resource], once its body is there. It has the checks of
     * [answer] that are about the client's side; the others are for the server that the request goes to.
     */
    private suspend fun forwarded(inbound: InboundRequest, resource: ProxiedResource): Reply.Single {
        val request = inbound.message
        val block1 = request.options.block1
        val block2 = request.options.block2
        val limits = inbound.link.limits
        // A copy of an OSCORE message is refused by the server it is for, so what is remembered of one that anybody may
        // have sent may go when there is no more room (RFC 7252 §4.5). Else a flood of them would keep out all others.
        if (resource.isUnverified && resource.request.hasOscore) inbound.isRepeatable = true
        if (!limits.isReliable && (block1?.isBert == true || block2?.isBert == true)) {
            return Reply.Single(CoapResponse.error(CoapCode.BAD_REQUEST, "Block size exponent 7 is reserved"))
        }
        if (block1 == null && request.payloadSize > config.maxRequestBodySize) {
            val limit = config.maxRequestBodySize.toLong()
            return Reply.Single(CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE).withOptions { size1(limit) })
        }
        val now = endpoint.now()
        val echo = request.options.echo
        if (echo != null && checksAddress(inbound, null) && addressVerification.verify(inbound.peer, echo, now)) {
            // RFC 9175 §2.4 item 3, as in [answer]: the server that it is for must not run it twice either.
            addressVerification.takeWithheld(inbound.peer, request, now)?.let { return Reply.Single(it) }
        }
        val key = OperationKey.of(inbound.peer, identity = null, request)
        // Its client may have shown its address, or the proxy may have forgotten that it did, since the transfer began.
        val own = transfersOf(null, inbound.link, resource)
        val other = if (resource.isUnverified) transfersOf(null, inbound.link, null) else unverifiedTransfers
        val places = listOf(own, other)
        if (block2 != null && block2.number > 0 && block1 == null) {
            for (place in places) {
                place.continued(key, request.token, block2, reserve = 0, now, limits)?.let { return Reply.Single(it) }
            }
            // What OSCORE protects is taken once by its server, so it cannot run again for the rest of an answer.
            if (resource.request.hasOscore || !canRunAgain(request)) {
                return Reply.Single(CoapResponse.error(CoapCode.REQUEST_ENTITY_INCOMPLETE, "No response body to continue"))
            }
        }
        var effective = request
        var control: BlockOption? = null
        if (block1 != null) {
            val place = if (block1.number == 0L) own else places.find { it.hasUpload(key, now) } ?: own
            when (val result = place.receiveBlock1(key, request, block1, now, limits)) {
                is BlockwiseServer.Block1Result.Streamed -> error("What is forwarded is assembled first")
                is BlockwiseServer.Block1Result.Respond -> return Reply.Single(result.response)
                is BlockwiseServer.Block1Result.Assembled -> {
                    effective = result.request
                    control = result.control
                }
            }
        }
        val target = Target(resource, AccessPolicy.Public, freshness = null, resource.echoValues)
        val reply = handled(inbound, request, effective, control, null, target, key, now)
        val goesAnyway = reply.observation == null && ProxiedOptions.ignoresNoResponse(reply.response.options)
        if (!goesAnyway) return reply
        return Reply.Single(reply.response, isChallenge = reply.isChallenge, ignoresNoResponse = true)
    }

    /**
     * Processes the Outer Block options of [inbound] before message security sees it (RFC 8613 §8.2.1). False when that is
     * the end of this request, which was one block of several, and it is answered.
     */
    private suspend fun isWhole(inbound: InboundRequest, started: Duration): Boolean {
        val options = inbound.message.options
        // RFC 7252 §5.4.1, §5.4.3: with every option recognized, those left are too long or repeated, and unreadable.
        val unreadable = options.unrecognizedCritical(options.map { it.number }.toSet())
        val numbers = unreadable.joinToString { it.number.toString() }
        val response = if (unreadable.isEmpty()) {
            outerBlocks.receive(inbound) ?: return true
        } else {
            CoapResponse.error(CoapCode.BAD_OPTION, "Unrecognized critical option $numbers")
        }
        // A duplicate gets the same answer or a 4.08, and changes nothing that came before it. So a flood of blocks from
        // forged addresses does not fill the deduplication cache with entries that must stay, which would keep out requests.
        inbound.isRepeatable = true
        val answer = if (unreadable.isNotEmpty() && !inbound.isConfirmable) {
            inbound.reject(EndpointEvent.MessageRejected.Reason.UNRECOGNIZED_CRITICAL_OPTION, "options $numbers")
            Answer.NONE
        } else {
            log.debug { "${response.code} to an outer block from ${inbound.peer}" }
            answerUnprotected(inbound, response)
        }
        completed(inbound, inbound.message.code, null, null, answer, started)
        return false
    }

    /**
     * What the server sent in answer to a request, for [EndpointEvent.RequestCompleted]: the inner [code] of its
     * response, or the one No-Response suppressed ([isSuppressed]); null when no response went out.
     */
    private class Answer(val code: CoapCode?, val isSuppressed: Boolean = false) {
        companion object {
            val NONE = Answer(null)
        }
    }

    /**
     * Reports [EndpointEvent.RequestCompleted] for [inbound], unless no one listens. [resourceSegments] are the
     * Uri-Path of a request that found its resource, and so that resource's path in the tree, also when it was
     * removed meanwhile.
     */
    private fun completed(
        inbound: InboundRequest,
        method: CoapCode,
        resourceSegments: List<String>?,
        identity: SecurityIdentity?,
        answer: Answer,
        started: Duration,
    ) {
        if (!endpoint.reportsEvents) return
        val duration = endpoint.now() - started
        val path = resourceSegments?.joinToString("/", prefix = "/")
        endpoint.report(EndpointEvent.RequestCompleted(inbound.peer, method, path, answer.code, answer.isSuppressed, identity, duration))
    }

    /**
     * [request] in a log line. The path of a protected one is encrypted on the wire (RFC 8613 §4.1), so a log, which
     * often leaves the device, names who sent it instead.
     */
    private fun describe(request: CoapMessage, unprotected: UnprotectedRequest?): String =
        if (unprotected == null) "${request.code} ${request.options.path}" else "protected ${request.code} by ${unprotected.identity.description}"

    /** 5.00 with Max-Age 0, the shape of [securityError]: the answer when the pipeline itself failed. */
    private fun internalError(): CoapResponse = CoapResponse(CoapCode.INTERNAL_SERVER_ERROR, OptionSet.build { maxAge(0) })

    /**
     * Answers without message security; a failure to send even that is only logged, as nothing else can be sent.
     * Returns what went out.
     */
    private suspend fun answerUnprotected(inbound: InboundRequest, response: CoapResponse): Answer {
        try {
            inbound.respond(response.toMessage(inbound.message.token))
            return Answer(response.code)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            logUnsent(inbound, e) { "Could not answer ${inbound.message.code} from ${inbound.peer}" }
            return Answer.NONE
        }
    }

    /** Logs that the answer to [inbound] was not sent because of [failure]: a fault of this side, unless [isPeersDoing]. */
    private inline fun logUnsent(inbound: InboundRequest, failure: Exception, text: () -> String) {
        if (inbound.link.isPeersDoing(failure)) log.debug { "${text()}: ${failure.message}" } else log.error(failure) { text() }
    }

    /**
     * RFC 8613 §8.2: a security error is answered unprotected, with Outer Max-Age 0, carrying either the
     * security layer's structured error body (such as an EDHOC error message, RFC 9668 §3.3.1) in its
     * Content-Format, or the diagnostic text (RFC 7252 §5.5.2).
     */
    private fun securityError(e: MessageSecurityException): CoapResponse {
        val body = e.errorPayload
        val options = OptionSet.build {
            if (body != null) e.contentFormat?.let { contentFormat(it) }
            maxAge(0)
        }
        return CoapResponse(e.responseCode, options, body ?: e.diagnostic?.encodeToByteArray() ?: ByteArray(0))
    }

    /**
     * Whether [request] has a body that only its Content-Format says how to read, and none that can be read itself
     * (RFC 8132 §2.3.1, §3). One without a body is served: it may ask for a later block of its response
     * (RFC 7959 §2.7).
     */
    private fun lacksFormat(request: CoapMessage): Boolean {
        if (request.payloadSize == 0 || request.options.contentFormat != null) return false
        return request.code == CoapCode.FETCH || request.code == CoapCode.PATCH || request.code == CoapCode.IPATCH
    }

    /** The reply to [request] for its [target], or null when the request is rejected without one. */
    private suspend fun answer(inbound: InboundRequest, request: CoapMessage, unprotected: UnprotectedRequest?, target: Target): Reply? {
        val options = request.options
        val peer = inbound.peer
        val resource = target.resource

        fun refused(response: CoapResponse): Reply.Single = inbound.refusedWith(response, unprotected)
        // ADR 0008: the policy decides before any work for the request, so a refused one buffers no Block1 or
        // Q-Block1 body, touches no observation, gets no held-back response and no burst, and runs no handler.
        refusal(inbound, request, unprotected, target)?.let { return refused(it) }
        val freshness = target.freshness?.takeIf { it.covers(request.code) }
        // RFC 9177 §4.1: Q-Block1 and Q-Block2 count as recognized only where the Q-Block layer takes them. It does not
        // take requests that must be fresh, so that every one of their blocks goes past the check below (ADR 0021).
        val takesQBlock = qBlock.accepts(inbound, unprotected)
        val qBlockAccepted = freshness == null && takesQBlock && !pushesPastHandler(inbound, request, resource)
        val recognized = OptionCheck.SERVER_RECOGNIZED + (if (qBlockAccepted) OptionCheck.Q_BLOCK_RECOGNIZED else emptySet()) +
            (resource?.recognizedOptions ?: emptySet())
        val unrecognized = options.unrecognizedCritical(recognized)
        if (unrecognized.isNotEmpty()) {
            val numbers = unrecognized.joinToString { it.number.toString() }
            // Q-Block that only this resource goes without is an option the server knows, so a 4.02 can say so. For a
            // Reset, which anybody can send, a client does not repeat a protected POST without Q-Block (ADR 0008).
            val isKnown = takesQBlock && !qBlockAccepted &&
                options.unrecognizedCritical(recognized + OptionCheck.Q_BLOCK_RECOGNIZED).isEmpty()
            if (!inbound.isConfirmable && !isKnown) {
                // RFC 7252 §5.4.1: in a Non-confirmable message they cause a rejection.
                inbound.reject(EndpointEvent.MessageRejected.Reason.UNRECOGNIZED_CRITICAL_OPTION, "options $numbers")
                return null
            }
            return refused(CoapResponse.error(CoapCode.BAD_OPTION, "Unrecognized critical option $numbers"))
        }
        if (options.proxyUri != null || options.proxyScheme != null) {
            return refused(CoapResponse.error(CoapCode.PROXYING_NOT_SUPPORTED, "This server is not a forward-proxy"))
        }
        if (resource == null) return refused(CoapResponse(CoapCode.NOT_FOUND))
        val block1 = options.block1
        val block2 = options.block2
        val limits = inbound.link.limits
        if (!limits.isReliable && (block1?.isBert == true || block2?.isBert == true)) {
            // RFC 7959 §2.2: SZX 7 is reserved and MUST lead to 4.00; it is BERT on RFC 8323 transports only.
            return refused(CoapResponse.error(CoapCode.BAD_REQUEST, "Block size exponent 7 is reserved"))
        }
        if (lacksFormat(request)) {
            // RFC 8132 §2.3.1 and §3.4: the first block of a body is refused already, so nothing is kept of it.
            val diagnostic = "${request.code.description} body without Content-Format"
            return refused(CoapResponse.error(CoapCode.UNSUPPORTED_CONTENT_FORMAT, diagnostic))
        }
        val now = endpoint.now()
        val checksAddress = checksAddress(inbound, unprotected)
        val echo = options.echo
        val key = OperationKey.of(peer, unprotected?.identity, request)
        val isQBlock = qBlockAccepted && QBlockServer.carriesQBlock(options)
        val streaming = streaming(resource, request.code, inbound, unprotected)
        val limit = streaming?.maxSize ?: config.maxRequestBodySize.toLong()
        if (block1 == null && options.qBlock1 == null && request.payloadSize > limit) {
            // RFC 7959 §2.9.3: a body of one message beyond the bound, Q-Block2 or not; Size1 says what fits.
            return refused(CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE).withOptions { size1(limit) })
        }
        if (checksAddress && echo != null && addressVerification.verify(peer, echo, now)) {
            // RFC 9175 §2.4 item 3: the repeat of a request whose response was held back, which must not run twice.
            addressVerification.takeWithheld(peer, request, now)?.let { withheld ->
                if (!isQBlock) return Reply.Single(withheld)
                return qBlockOf(unprotected, inbound.link)
                    .serve(QBlockRequest(inbound, request, unprotected), withheld, key, limits)
            }
        }
        if (isQBlock) {
            // RFC 7641 §7, RFC 9175 §2.4 item 3: a registration with Q-Block has notification bodies, bursts of their
            // own, sent to its address for as long as it lasts, so under every policy that checks addresses its
            // address is verified first, whatever the size of the first response. A FETCH uploaded in Q-Block1 carries
            // Observe 0 on every block, and each is challenged until one comes back with the Echo value.
            val registers = options.observe == OBSERVE_REGISTER && (request.code == CoapCode.GET || request.code == CoapCode.FETCH) &&
                (resource as? ObservableResource)?.isObservable == true
            if (registers && checksAddress && !addressVerification.verify(peer, echo, now)) return challenge(peer, now)
            return qBlockOf(unprotected, inbound.link)
                .answer(QBlockRequest(inbound, request, unprotected), resource, key, limits, streaming)
        }

        val blockwise = transfersOf(unprotected, inbound.link, resource)
        // Before the freshness check: a block of what is kept runs no handler, so the request for it need not be fresh.
        if (block2 != null && block2.number > 0 && block1 == null) {
            blockwise.continued(key, request.token, block2, reserve, now, limits)?.let { return Reply.Single(it) }
            if (!canRunAgain(request)) {
                return Reply.Single(CoapResponse.error(CoapCode.REQUEST_ENTITY_INCOMPLETE, "No response body to continue"))
            }
        }
        if (freshness != null) {
            refuseStale(inbound, request, unprotected, freshness, target.echoValues)?.let { refusal ->
                // Only a block without a value comes from a client that repeats each block, as libcoap's does. A stale value
                // comes from one that carries it through its upload, as kcoap's does, or was held back since an older upload.
                if (block1 != null && block1.number > 0 && echo == null) blockwise.awaitRepeat(key, block1, request.payload, now)
                return refusal
            }
        }

        var effective = request
        var block1Control: BlockOption? = null
        var produced: CoapResponse? = null
        if (block1 != null) {
            when (val result = blockwise.receiveBlock1(key, request, block1, now, limits, streaming)) {
                is BlockwiseServer.Block1Result.Respond -> return Reply.Single(result.response)
                is BlockwiseServer.Block1Result.Assembled -> {
                    effective = result.request
                    block1Control = result.control
                }
                is BlockwiseServer.Block1Result.Streamed -> {
                    produced = answerTo(result, blockwise, key) ?: return Reply.Single(blockwise.goOn(result.control))
                    effective = result.request
                    if (!block1.more) block1Control = result.control
                }
            }
        }
        return handled(inbound, request, effective, block1Control, unprotected, target, key, now, produced)
    }

    /**
     * What the handler that takes the body with [key] in pieces answers to [received]: to its last block whatever it is. To
     * an earlier one only an error, which may end the upload early (RFC 7959 §2.9), or null when the client has to go on. A
     * success waits for the last block, since the client takes one for the answer to that (§2.3).
     *
     * A function of its own for the same reason as [handled].
     */
    private suspend fun answerTo(
        received: BlockwiseServer.Block1Result.Streamed,
        blockwise: BlockwiseServer,
        key: OperationKey,
    ): CoapResponse? {
        if (!received.control.more) return received.stream.answer()
        val error = received.stream.answerAfter(received.piece)?.takeUnless { it.isSuccess } ?: return null
        blockwise.end(key, received.stream, endpoint.now())
        return error
    }

    /**
     * How many bytes the body of a [method] request for [resource] may have when its handler takes that in pieces
     * ([CoapResource.streamedBodyLimit]), or null when it gets the body whole.
     */
    internal fun streamedLimit(resource: CoapResource, method: CoapCode): Long? =
        if (method in STREAMED_METHODS) resource.streamedBodyLimit(method) else null

    /**
     * Whether [request] brings a block of a body for a handler that takes that in pieces over a connection with Q-Block1.
     * There the client sends all of the body at once (RFC 9177 Appendix B), and nothing can slow it down to the handler's
     * pace, as the answers to Block1 do. The client sends it that way after a 4.02.
     *
     * This comes before the check of the critical options, so the value of Q-Block1 may still be one nobody can read.
     */
    private fun pushesPastHandler(inbound: InboundRequest, request: CoapMessage, resource: CoapResource?): Boolean =
        CoapOptions.Q_BLOCK1.number in request.options && !inbound.link.capabilities.hasMessageTypes &&
            resource != null && streamedLimit(resource, request.code) != null

    /** How the handler of [resource] gets the body of a [method] request in pieces, or null when it does not. */
    private fun streaming(
        resource: CoapResource,
        method: CoapCode,
        inbound: InboundRequest,
        unprotected: UnprotectedRequest?,
    ): RequestBodyStream.Streaming? = streamedLimit(resource, method)?.let { maxSize ->
        RequestBodyStream.Streaming(maxSize) { first ->
            stream(resource, contextOf(first, inbound, unprotected, resource))
        }
    }

    /** A request body on its way to the handler of [resource], which starts now. */
    private fun stream(resource: CoapResource, context: RequestContext): RequestBodyStream {
        val stream = RequestBodyStream()
        CoroutineScope(endpoint.scope.coroutineContext + handlers).launch(CoroutineName("coap-server-upload")) {
            stream.run { body -> invoke(resource, context, stream) { resource.handleStreamed(context, body) } }
        }
        return stream
    }

    private fun contextOf(
        request: CoapMessage,
        inbound: InboundRequest,
        unprotected: UnprotectedRequest?,
        resource: CoapResource,
    ): RequestContext {
        val identity = unprotected?.identity
        return RequestContext(request, inbound.peer, identity, resource, inbound, inbound.peerIdentity, entityTags)
    }

    /**
     * The reply of the resource of [target] to [request], after the checks of [answer]. [effective] is the request with
     * its whole body, [block1Control] the Block1 option that acknowledges its last block, if it came in blocks. For a
     * handler that took the body in pieces, [produced] is what it answered.
     *
     * A function of its own because HotSpot never compiles one with more than 8,000 bytes of bytecode: as a part of
     * [answer] this had both run in the interpreter for every request.
     */
    private suspend fun handled(
        inbound: InboundRequest,
        request: CoapMessage,
        effective: CoapMessage,
        block1Control: BlockOption?,
        unprotected: UnprotectedRequest?,
        target: Target,
        key: OperationKey,
        now: Duration,
        produced: CoapResponse? = null,
    ): Reply.Single {
        val options = request.options
        val peer = inbound.peer
        val resource = checkNotNull(target.resource) { "A request without a resource is answered before" }
        val block2 = options.block2
        val limits = inbound.link.limits
        val checksAddress = checksAddress(inbound, unprotected)
        val freshness = target.freshness?.takeIf { it.covers(request.code) }

        val observable = resource as? ObservableResource
        val observe = options.observe
        val isObserveMethod = request.code == CoapCode.GET || request.code == CoapCode.FETCH
        // Whether an OSCORE message for another server ends the observation is that server's to say (RFC 8613
        // §4.1.3.5.1).
        if (observe == OBSERVE_DEREGISTER && isObserveMethod && !inbound.isProtectedForAnother) {
            observations.remove(peer, request.token, unprotected?.identity, ObserverRemoved.Reason.DEREGISTERED)
        }
        val registering = observe == OBSERVE_REGISTER && isObserveMethod && observable != null &&
            observable.isObservable && (block2 == null || block2.number == 0L)
        if (registering && checksAddress && config.amplification == AmplificationPolicy.ALL_RESPONSES &&
            !addressVerification.verify(peer, options.echo, now)
        ) {
            // RFC 7641 §7: one registration has notifications sent to its address for as long as it lasts. The
            // GET or FETCH is idempotent, so once answered its duplicate may be processed again anyway (§4.5).
            return challenge(peer, now)
        }

        val context = contextOf(effective, inbound, unprotected, resource)
        // A change counted from here on may be missing from the response: the observation notifies it (RFC 7641 §4.5).
        val changesSeen = observable?.changeCount ?: 0L
        var observation: ServerObservation? = null
        // From here on the client may deregister what this request registers.
        val onlyItsServerKnows = inbound.isProtectedForAnother && !inbound.link.isFromPeer
        val pending = if (registering) {
            observations.begin(peer, request.token, unprotected?.identity, onlyItsServerKnows)
        } else {
            null
        }
        var response = try {
            val handled = acceptable(resource, options, produced ?: invoke(resource, context))
            var answer = entityTags.validated(effective, handled)
            if (pending != null && observable != null && observable.isObservable && answer.isSuccess) {
                observation = ServerObservation(
                    this, observable, inbound.link, request.token, effective, unprotected, unprotected?.identity, block2?.size, key, now,
                    changesSeen = changesSeen, registered = handled,
                )
                val registration = observations.register(observation, pending)
                if (registration == ObservationRegistry.Registration.ADDED) {
                    answer = answer.withOptions { observe(observable.nextSequence()) }
                } else {
                    // RFC 7641 §4.1: a server unwilling or unable to add an observer answers as to a plain GET;
                    // here because it stopped meanwhile, the observer bounds are reached (§7), another identity
                    // has the endpoint and token (ADR 0008), the client deregistered or left meanwhile, or the
                    // resource or the security context was removed.
                    observation = null
                    if (resource is ProxiedResource) answer = resource.unobserved(answer)
                    answer = answer.withOptions { remove(CoapOptions.OBSERVE.number) }
                    limitOf(registration)?.let { endpoint.report(EndpointEvent.LimitReached(peer, it)) }
                }
            } else if (CoapOptions.OBSERVE.number in answer.options) {
                // RFC 7641 §4.1: only a registered observer gets a response with Observe.
                answer = answer.withOptions { remove(CoapOptions.OBSERVE.number) }
            }
            answer
        } finally {
            pending?.let { observations.end(it) }
        }
        block1Control?.let { control -> response = response.withOptions { block1(control) } }
        if (freshness != null && response.isSuccess && CoapOptions.ECHO.number !in response.options) {
            // RFC 9175 §2.3: a "preemptive" value, with which the client's next request needs no round trip more.
            val next = target.echoValues.current(freshness.within, endpoint.config.timeSource)
            response = response.withOptions { echo(next) }
        }
        val served = transfersOf(unprotected, inbound.link, resource)
            .serve(key, request.token, block2, response, reserve, now, limits)
        if (observation != null && !served.isSuccess) {
            // A representation that fits no block became 5.00, which ends the client's observation
            // (RFC 7641 §3.2), so the server keeps no observer for it either.
            observations.remove(observation, ObserverRemoved.Reason.ERROR_RESPONSE, "registration ${served.code}")
            return Reply.Single(served.withOptions { remove(CoapOptions.OBSERVE.number) })
        }
        return Reply.Single(served, observation)
    }

    /**
     * The handler's response to [request] for the Q-Block layer ([QBlockServer]): the whole body of a Q-Block1
     * upload, or a request carrying Q-Block2, after the checks of [answer]. A GET or FETCH with Observe 1
     * deregisters as always. One with Observe 0 to an observable resource that answers 2.xx adds an observer
     * (RFC 7641 §4.1), returned with the response, which then carries the Observe value: its notifications go
     * on the request's token as Q-Block2 bodies of at most [blockSize] bytes (RFC 9177 §4.5), and are found by
     * the client's follow-ups under [key]. A server unwilling or unable to add it answers as to a plain request,
     * without Observe. Accept is honoured (RFC 7252 §5.10.4). For a handler that took the body in pieces, [produced] is
     * what it answered.
     */
    internal suspend fun respondTo(
        resource: CoapResource,
        request: CoapMessage,
        inbound: InboundRequest,
        unprotected: UnprotectedRequest?,
        key: OperationKey,
        blockSize: Int,
        produced: CoapResponse? = null,
    ): Reply.Single {
        val options = request.options
        val isObserveMethod = request.code == CoapCode.GET || request.code == CoapCode.FETCH
        if (options.observe == OBSERVE_DEREGISTER && isObserveMethod) {
            observations.remove(inbound.peer, request.token, unprotected?.identity, ObserverRemoved.Reason.DEREGISTERED)
        }
        val observable = (resource as? ObservableResource)?.takeIf { it.isObservable }
        val context = contextOf(request, inbound, unprotected, resource)
        // A change counted from here on may be missing from the response: the observation notifies it (RFC 7641 §4.5).
        val changesSeen = observable?.changeCount ?: 0L
        val registering = options.observe == OBSERVE_REGISTER && isObserveMethod && observable != null
        // From here on the client may deregister what this request registers.
        val pending = if (registering) observations.begin(inbound.peer, request.token, unprotected?.identity) else null
        val response = try {
            val handled = acceptable(resource, options, produced ?: invoke(resource, context))
            val answer = entityTags.validated(request, handled)
            if (pending != null && observable != null && answer.isSuccess) {
                val observation = ServerObservation(
                    this, observable, inbound.link, request.token, request, unprotected, unprotected?.identity, null, key,
                    endpoint.now(), qBlockSize = blockSize, changesSeen = changesSeen, registered = handled,
                )
                val registration = observations.register(observation, pending)
                if (registration == ObservationRegistry.Registration.ADDED) {
                    return Reply.Single(answer.withOptions { observe(observable.nextSequence()) }, observation)
                }
                limitOf(registration)?.let { endpoint.report(EndpointEvent.LimitReached(inbound.peer, it)) }
            }
            answer
        } finally {
            pending?.let { observations.end(it) }
        }
        // RFC 7641 §4.1: only a registered observer gets a response with Observe.
        val plain = if (CoapOptions.OBSERVE.number in response.options) response.withOptions { remove(CoapOptions.OBSERVE.number) } else response
        return Reply.Single(plain)
    }

    /**
     * [response], for a request answered before anything acted on it: a duplicate may be processed again, so its
     * deduplication entry may be forgotten for room (RFC 7252 §4.5). Not when message security verified it
     * ([unprotected]): verifying recorded it, as OSCORE records the Partial IV in its replay window (RFC 8613
     * §7.4), so a duplicate processed again would end in a replay error instead of the same answer.
     */
    private fun InboundRequest.refusedWith(
        response: CoapResponse,
        unprotected: UnprotectedRequest?,
        ignoresNoResponse: Boolean = false,
    ): Reply.Single {
        if (unprotected == null) isRepeatable = true
        return Reply.Single(response, ignoresNoResponse = ignoresNoResponse)
    }

    // ---------------------------------------------------------------- freshness (RFC 9175 §2.3, ADR 0021)

    /**
     * The 4.01 for [request] unless it carries one of [echoValues] made less than [freshness] asks ago, which nothing
     * then processes further (RFC 9175 §2.3), or null when it does.
     *
     * Every block of an upload is asked, not the first and last only: one held back since an earlier upload would
     * otherwise become part of a later one with the same options, which the handler then runs on.
     *
     * The 4.01 has Max-Age 0, as a cache may keep an error (RFC 7252 §5.9.2) and Echo is no part of its key, so the
     * repeat would get the old value again. It ignores No-Response: without it the client could never be served.
     *
     * A deregistration ends the observation all the same (RFC 7641 §3.6: remove the entry, then process the request as
     * usual). To end one's own observation need not be fresh, and on a connection nothing else would end it (RFC 8323
     * §7.4), since clients do not repeat a deregistration.
     */
    private suspend fun refuseStale(
        inbound: InboundRequest,
        request: CoapMessage,
        unprotected: UnprotectedRequest?,
        freshness: RequestFreshness,
        echoValues: EchoValues,
    ): Reply.Single? {
        val peer = inbound.peer
        val echo = request.options.echo
        val isProtected = isProtected(inbound, unprotected)
        if (isProtected && echoValues.isFresh(echo, freshness.within)) return null
        if (request.options.observe == OBSERVE_DEREGISTER && (request.code == CoapCode.GET || request.code == CoapCode.FETCH)) {
            observations.remove(peer, request.token, unprotected?.identity, ObserverRemoved.Reason.DEREGISTERED)
        }
        // A peer's request that was refused: logged once, at DEBUG, without the path, which OSCORE encrypted.
        val problem = when {
            !isProtected -> "nothing protects it"
            echo == null -> "it has no Echo value"
            else -> "its Echo value is stale"
        }
        log.debug { "Asked $peer for a fresh request (RFC 9175 §2.3): $problem" }
        endpoint.report(SecurityRejected(peer, SecurityRejected.Reason.REQUEST_NOT_FRESH, CoapCode.UNAUTHORIZED))
        // §2.3: for freshness the value must be integrity protected, so here it would prove nothing.
        if (!isProtected) return inbound.refusedWith(CoapResponse(CoapCode.UNAUTHORIZED), unprotected)
        val value = echoValues.current(freshness.within, endpoint.config.timeSource)
        val response = CoapResponse(CoapCode.UNAUTHORIZED, OptionSet.build { echo(value).maxAge(0) })
        return inbound.refusedWith(response, unprotected, ignoresNoResponse = true)
    }

    /** Whether message security verified the request, or DTLS or TLS carried it, so that nobody can have changed its Echo. */
    private fun isProtected(inbound: InboundRequest, unprotected: UnprotectedRequest?): Boolean =
        unprotected != null || inbound.peerIdentity != PeerIdentity.None || inbound.peer.isOnSecureChannel

    // ---------------------------------------------------------------- access (ADR 0008)

    /**
     * The answer that refuses [request] for its [target], or null when the policy permits it. A path that does
     * not exist is governed by its nearest existing ancestor, so it is refused wherever an existing resource
     * would be, and gets 4.04 only from a policy that permits it.
     */
    private suspend fun refusal(
        inbound: InboundRequest,
        request: CoapMessage,
        unprotected: UnprotectedRequest?,
        target: Target,
    ): CoapResponse? {
        val path = request.options.uriPath
        val identity = unprotected?.identity
        val access = AccessRequest(request.code, path, target.resource, inbound.peer, identity, inbound.peerIdentity)
        val policy = target.access
        val refusal = refusalBy(policy, access) ?: return null
        // A peer's request the policy refused: logged once, at DEBUG; its RequestCompleted counts it.
        log.debug { "Refused ${describe(request, unprotected)} from ${inbound.peer}: $policy" }
        return refusal
    }

    /**
     * What [policy] refuses [access] with, or null when it permits it: 4.01 asks the client to authenticate first (RFC
     * 7252 §5.9.2.2), and one that message security authenticated and is still refused gets 4.03 (§5.9.2.4).
     */
    private suspend fun refusalBy(policy: AccessPolicy, access: AccessRequest): CoapResponse? = when {
        policy.permits(access) -> null
        access.securityIdentity == null -> CoapResponse(CoapCode.UNAUTHORIZED)
        else -> CoapResponse(CoapCode.FORBIDDEN)
    }

    /**
     * The policy that governs [resource] now: its own or its nearest ancestor's, else [CoapServerConfig.defaultAccess].
     * Null when it is not in this server's tree any more, where nothing says who may have it.
     */
    private fun governing(resource: CoapResource): AccessPolicy? {
        var access = resource.access
        var current = resource
        while (true) {
            current = current.parent ?: break
            access = access ?: current.access
        }
        return if (current === rootResource) access ?: config.defaultAccess else null
    }

    /**
     * Whether the handler may run for [request], which asks for a later block of a response that is no longer kept: a GET
     * or FETCH only, as an unsafe method would have its effect twice (RFC 7252 §5.1), and a FETCH only with its body.
     * Clients may leave that out here (RFC 7959 §2.7), and without it the FETCH asks for something else (RFC 8132 §2),
     * whose blocks the client would take for the rest of what it has.
     */
    internal fun canRunAgain(request: CoapMessage): Boolean =
        request.code == CoapCode.GET || request.code == CoapCode.FETCH && request.payloadSize > 0

    /**
     * The resource a request names, null if none, the policy that governs it, and how fresh its requests must be, null
     * if nothing asks for that, by the [echoValues] of the resource that says so.
     */
    private class Target(
        val resource: CoapResource?,
        val access: AccessPolicy,
        val freshness: RequestFreshness?,
        val echoValues: EchoValues,
    )

    /**
     * The resource at [segments] and its policy, found in one walk down the tree from the root: the deepest policy
     * set on the way, the resource's own or its nearest ancestor's, else [CoapServerConfig.defaultAccess]. A path
     * that does not exist gets the policy of its nearest existing ancestor. Taken from the walk rather than from
     * the resource's parent links, a resource removed meanwhile, which has none, keeps the policy it inherited. The
     * freshness it asks for is found the same way.
     */
    private fun lookUp(segments: List<String>): Target {
        var current: CoapResource = rootResource
        var access = current.access
        var freshness = current.freshness
        var echoValues = current.echoValues
        fun target(resource: CoapResource?) = Target(resource, access ?: config.defaultAccess, freshness, echoValues)
        for (segment in segments) {
            current = current.child(segment) ?: return target(null)
            current.access?.let { access = it }
            current.freshness?.let {
                freshness = it
                echoValues = current.echoValues
            }
        }
        return target(current)
    }

    /**
     * Whether `/.well-known/core` shows [resource], governed by [policy], to the caller of [context]: a GET by it.
     * A policy that throws hides that one link (fail closed) and is logged, so the rest of the document, the
     * Public EDHOC resource among it, is still served.
     */
    internal suspend fun permitsDiscovery(policy: AccessPolicy, resource: CoapResource, context: RequestContext): Boolean {
        val request = AccessRequest(
            CoapCode.GET, resource.segments, resource, context.peer, context.securityIdentity, context.peerIdentity,
        )
        return try {
            policy.permits(request)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.error(e) { "The access policy of ${resource.path} failed; /.well-known/core leaves it out" }
            false
        }
    }

    /**
     * Whether a registration of the client on [link] with [token] for [resource] would find a place among the observers
     * now, as far as the resource does not say so. What keeps it out is reported, as no answer without Observe is to
     * follow.
     */
    internal suspend fun hasPlaceFor(link: PeerLink, token: ByteArray, resource: ProxiedResource): Boolean {
        val refusal = observations.refusalNow(link, token, resource) ?: return true
        limitOf(refusal)?.let { endpoint.report(EndpointEvent.LimitReached(link.peer, it)) }
        return false
    }

    private fun limitOf(registration: ObservationRegistry.Registration): EndpointEvent.LimitReached.Limit? = when (registration) {
        ObservationRegistry.Registration.TOO_MANY_OBSERVERS -> EndpointEvent.LimitReached.Limit.OBSERVERS
        ObservationRegistry.Registration.TOO_MANY_FOR_RESOURCE -> EndpointEvent.LimitReached.Limit.OBSERVERS_PER_RESOURCE
        ObservationRegistry.Registration.TOO_MANY_FOR_PEER -> EndpointEvent.LimitReached.Limit.OBSERVERS_PER_PEER
        ObservationRegistry.Registration.ADDED,
        ObservationRegistry.Registration.CLOSED,
        ObservationRegistry.Registration.IDENTITY_CONFLICT,
        ObservationRegistry.Registration.DEREGISTERED,
        ObservationRegistry.Registration.LINK_ENDED,
        ObservationRegistry.Registration.REMOVED,
        ObservationRegistry.Registration.SECURITY_CONTEXT_GONE,
        -> null
    }

    /**
     * RFC 7252 §5.10.4: a successful representation in another Content-Format than the one the client
     * accepts becomes 4.06 Not Acceptable. Error responses take precedence, and responses without a
     * Content-Format say nothing about their format. Behind a proxy that is for the server that answered, and so is an
     * Accept option that cannot be read, which nobody rejected here.
     */
    private fun acceptable(resource: CoapResource, options: OptionSet, response: CoapResponse): CoapResponse {
        if (resource is ProxiedResource) return response
        val accept = options.accept ?: return response
        val format = response.contentFormat
        if (!response.isSuccess || format == null || format == accept) return response
        return CoapResponse.error(CoapCode.NOT_ACCEPTABLE)
    }

    /**
     * The handler's response: what it returned, the response of a [CoapResponseException] it threw, an ordinary
     * outcome logged at DEBUG, or for any other exception a bare 5.00, a failure logged at ERROR. An expired
     * `withTimeout` of the handler's own is such a failure; only the cancellation of the server's coroutine passes.
     */
    private suspend fun invoke(resource: CoapResource, context: RequestContext): CoapResponse =
        invoke(resource, context, stream = null) {
            if (streamedLimit(resource, context.method) == null) {
                resource.handle(context)
            } else {
                val body = context.payload
                resource.handleStreamed(context, if (body.isEmpty()) emptyFlow() else flowOf(body))
            }
        }

    /**
     * Like the other one, for what [handler] answers. One that fails once the rest of its [stream] will not come does what it
     * should, and nobody waits for its answer.
     */
    private suspend fun invoke(
        resource: CoapResource,
        context: RequestContext,
        stream: RequestBodyStream?,
        handler: suspend () -> CoapResponse,
    ): CoapResponse = try {
        // One smaller than a block is read at once, and is then a response like any other.
        handler().held(Blockwise.MAX_BLOCK_SIZE)
    } catch (e: CoapResponseException) {
        log.debug { "Handler of ${resource.path} answered ${context.method} with ${e.response.code}" }
        e.response
    } catch (thrown: Throwable) {
        val e = failureOf(thrown)
        if (stream?.isAbandoned == true) {
            log.debug { "Handler of ${resource.path} gave up ${context.method}: ${e.message}" }
        } else {
            log.error(e) { "Handler of ${resource.path} failed on ${context.method}" }
        }
        CoapResponse(CoapCode.INTERNAL_SERVER_ERROR)
    }

    /** Sends [reply] and returns what went out. */
    private suspend fun send(inbound: InboundRequest, request: CoapMessage, unprotected: UnprotectedRequest?, reply: Reply): Answer =
        when (reply) {
            is Reply.Single -> send(inbound, request, unprotected, reply)
            // RFC 9177 §4.3, Appendix B: an Empty ACK for a Confirmable block, and on a connection it counts as answered.
            Reply.None -> {
                inbound.finishWithoutResponse()
                Answer.NONE
            }
            is Reply.Body -> {
                val sent = qBlockOf(unprotected, inbound.link).send(QBlockRequest(inbound, request, unprotected), reply)
                val challenge = sent.challenge
                if (challenge != null) {
                    send(inbound, request, unprotected, challenge)
                } else {
                    if (reply.isNew) {
                        // RFC 9177 §4.5: the registration response is a body; notifications follow once it went out.
                        reply.body.observation?.onRegistrationSent(null, inbound.message.type == CoapMessageType.CON, endpoint.now())
                    }
                    // What went out on this request: a block, a refused follow-up's 4.00, or nothing for a Continue.
                    Answer(sent.code)
                }
            }
        }

    private suspend fun send(inbound: InboundRequest, request: CoapMessage, unprotected: UnprotectedRequest?, reply: Reply.Single): Answer {
        val response = reply.response
        if (reply.observation == null && !reply.ignoresNoResponse && isSuppressed(request.options, response.code)) {
            // RFC 7967 §2: the client is not interested; a Confirmable request still gets its ACK.
            inbound.finishWithoutResponse()
            return Answer(response.code, isSuppressed = true)
        }
        val message = response.toMessage(request.token)
        if (!reply.isChallenge && mustVerifyAddress(inbound, request, unprotected, listOf(message), isBurst = false)) {
            val kept = if (AddressVerification.isRepeatSensitive(request.code)) AddressVerification.Withheld(request, response) else null
            // A registration whose response is not sent registers nothing (RFC 7641 §4.1).
            reply.observation?.let {
                observations.remove(it, ObserverRemoved.Reason.ERROR_RESPONSE, "address not verified")
            }
            return send(inbound, request, unprotected, challenge(inbound.peer, endpoint.now(), kept))
        }
        if (!reply.isChallenge && isLargeForNobody(inbound, request, message)) {
            reply.observation?.let {
                observations.remove(it, ObserverRemoved.Reason.ERROR_RESPONSE, "an unprotected answer")
            }
            log.debug { "An unprotected ${response.code} to an OSCORE message is too large for ${inbound.peer}" }
            val short = CoapResponse(CoapCode.BAD_GATEWAY, OptionSet.build { maxAge(0) })
            return send(inbound, request, unprotected, Reply.Single(short, isChallenge = true))
        }
        val observation = reply.observation
        val confirmable = isSeparateConfirmable(inbound, request, unprotected, reply)
        val delivery = try {
            val outgoing = unprotected?.protectResponse(message) ?: message
            log.debug { "${response.code} for ${describe(request, unprotected)} from ${inbound.peer}" }
            inbound.respond(outgoing, owner = observation ?: reply.owner, confirmable = confirmable)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            // Protecting or sending failed, for example the protected response does not fit: no observer
            // stays registered for a registration that was never answered, and a plain 5.00 is tried, unless a
            // bound of the endpoint refused the response, which the 5.00 would need as well (RFC 7252 §11.3).
            val bounded = e is CoapException && e.reason == CoapException.Reason.IDENTIFIERS_EXHAUSTED
            logUnsent(inbound, e) { "Could not send ${response.code} for ${describe(request, unprotected)} to ${inbound.peer}" }
            observation?.let { observations.remove(it, ObserverRemoved.Reason.FAILED, "registration: ${e.message}") }
            return if (bounded) Answer.NONE else answerUnprotected(inbound, internalError())
        }
        // Piggybacked, or written on a connection, the registration response has no delivery of its own.
        observation?.onRegistrationSent(delivery, delivery?.isConfirmable == true, endpoint.now())
        return Answer(response.code)
    }

    // ---------------------------------------------------------------- address verification

    /**
     * Whether [inbound] comes from a client that only its address stands for, whose responses
     * [CoapServerConfig.amplification] may hold back: RFC 9175 §2.6 speaks of unauthenticated clients, so
     * neither message security ([unprotected]) nor channel security (DTLS) may have authenticated it, and it
     * must have come on a link that does not verify addresses itself: in a datagram, since a connection's
     * handshake already showed that the client receives at its address.
     */
    private fun checksAddress(inbound: InboundRequest, unprotected: UnprotectedRequest?): Boolean =
        unprotected == null && !inbound.isProtectedForAnother && hasOnlyAnAddress(inbound)

    /** Whether the link of [inbound] says nothing of the client but its address, as [checksAddress] has it. */
    private fun hasOnlyAnAddress(inbound: InboundRequest): Boolean =
        config.amplification != AmplificationPolicy.OFF && !inbound.link.capabilities.verifiesAddress &&
            inbound.peerIdentity == PeerIdentity.None

    /**
     * Whether [message] answers an OSCORE message for another server without being one, and is so large that a client
     * with a forged address could want it ([CoapServerConfig.amplificationFactor]). Anybody can write an OSCORE
     * option, and a client that did is not asked for its address ([InboundRequest.isProtectedForAnother]). One that
     * means it cannot use such an answer: what is not protected is at best a short error (RFC 8613 §8.2).
     */
    private suspend fun isLargeForNobody(inbound: InboundRequest, request: CoapMessage, message: CoapMessage): Boolean {
        if (!inbound.isProtectedForAnother || !hasOnlyAnAddress(inbound)) return false
        if (CoapOptions.OSCORE.number in message.options) return false
        val limit = config.amplificationFactor.toLong() * UdpMessageCodec.encode(inbound.message).size
        if (UdpMessageCodec.encode(message).size <= limit) return false
        return !addressVerification.verify(inbound.peer, request.options.echo, endpoint.now())
    }

    /**
     * Whether [responses] in answer to [request], one response or with [isBurst] all the blocks of a
     * Q-Block2 burst, must wait until the client's address is verified (RFC 9175 §2.4 item 3): the client is
     * one whose address [checksAddress], [CoapServerConfig.amplification] covers the answer, its bytes on
     * the wire are more than [CoapServerConfig.amplificationFactor] times the request's, and the address is
     * not verified yet. When it says so, the caller sends [challenge] instead. Internal for the Q-Block2
     * burst path of QB-3 and its tests.
     */
    internal suspend fun mustVerifyAddress(
        inbound: InboundRequest,
        request: CoapMessage,
        unprotected: UnprotectedRequest?,
        responses: List<CoapMessage>,
        isBurst: Boolean,
    ): Boolean = mustVerifyAddress(inbound, request, unprotected, isBurst) { responses.sumOf { UdpMessageCodec.encode(it).size.toLong() } }

    /**
     * [mustVerifyAddress] for answers counted by their sender: [responseSize] gives every byte sent and about
     * to be sent in answer to [request], all Q-Block2 sets and retransmissions included (§2.4 item 3: "the
     * total size of the response(s) to that request"), and runs only when the check applies.
     */
    internal suspend fun mustVerifyAddress(
        inbound: InboundRequest,
        request: CoapMessage,
        unprotected: UnprotectedRequest?,
        isBurst: Boolean,
        responseSize: () -> Long,
    ): Boolean {
        if (!checksAddress(inbound, unprotected) || !addressVerification.appliesTo(isBurst)) return false
        val requestSize = UdpMessageCodec.encode(inbound.message).size
        if (!addressVerification.exceedsLimit(requestSize, responseSize(), isBurst)) return false
        return !addressVerification.verify(inbound.peer, request.options.echo, endpoint.now())
    }

    /**
     * Whether the Q-Block2 notification bodies of [observation] go Confirmable, whatever its resource asks
     * (RFC 9175 §2.4 item 3, RFC 7641 §7): its client is one whose address [CoapServerConfig.amplification]
     * checks (as [checksAddress] decides for a request), and that address is not verified, or no longer, after
     * [CoapServerConfig.verifiedAddressLifetime]. A Confirmable body goes block by block as each is acknowledged,
     * so an address that does not answer gets one block and its retransmissions, not a burst, before the
     * observer is removed (RFC 7641 §4.5).
     */
    internal suspend fun mustConfirmBodies(observation: ServerObservation): Boolean {
        val checked = config.amplification != AmplificationPolicy.OFF && observation.unprotected == null &&
            !observation.link.capabilities.verifiesAddress && observation.peerIdentity == PeerIdentity.None
        return checked && !addressVerification.verify(observation.peer, null, endpoint.now())
    }

    /**
     * Whether [reply] goes Confirmable if it goes separately, after an Empty ACK (RFC 7252 §5.2.2): it does,
     * except towards an address [CoapServerConfig.amplification] checks and that is not verified yet. Those get
     * every separate response Non-confirmable, the challenge included, since retransmissions to an address
     * that never acknowledges would multiply what [CoapServerConfig.amplificationFactor] allows, which
     * counts every byte sent there, as in QUIC (RFC 9175 §2.4 item 3, RFC 9000 §8.1). A link without message
     * types ignores it.
     */
    private suspend fun isSeparateConfirmable(
        inbound: InboundRequest,
        request: CoapMessage,
        unprotected: UnprotectedRequest?,
        reply: Reply.Single,
    ): Boolean {
        if (reply.isChallenge) return false
        if (unprotected != null || !hasOnlyAnAddress(inbound)) return true
        if (!addressVerification.appliesTo(isBurst = false)) return true
        return addressVerification.verify(inbound.peer, request.options.echo, endpoint.now())
    }

    /**
     * RFC 9175 §2.4 item 3: a short 4.01 Unauthorized whose Echo value the client returns to show that it
     * receives at its address, in place of the response, which [withheld] holds for the repeat when the request
     * must not run twice.
     */
    internal suspend fun challenge(peer: Endpoint, now: Duration, withheld: AddressVerification.Withheld? = null): Reply.Single {
        val echo = addressVerification.challenge(peer, now, withheld)
        keptSignal.trySend(Unit)
        log.debug { "Asked $peer to verify its address with Echo before a large response (RFC 9175 §2.4)" }
        return Reply.Single(CoapResponse(CoapCode.UNAUTHORIZED, OptionSet.build { echo(echo) }), isChallenge = true)
    }

    /**
     * The [challenge] for a client that a proxy does not know yet. It ignores No-Response, or a client that wants no
     * response would never learn why nothing is forwarded.
     */
    internal suspend fun challengeForwarding(inbound: InboundRequest): Reply.Single {
        val echo = addressVerification.challenge(inbound.peer, endpoint.now())
        keptSignal.trySend(Unit)
        log.debug { "Asked ${inbound.peer} to verify its address with Echo before forwarding for it (RFC 9175 §2.3)" }
        val response = CoapResponse(CoapCode.UNAUTHORIZED, OptionSet.build { echo(echo).maxAge(0) })
        return Reply.Single(response, isChallenge = true, ignoresNoResponse = true)
    }

    /**
     * RFC 7967 §2.1: bit 2 suppresses 2.xx, bit 8 4.xx and bit 16 5.xx responses. Not the answer to a block that more
     * follow: it is no response to the request but tells the client to go on or to stop, and an upload without it
     * would end there (RFC 7959 §2.5).
     */
    private fun isSuppressed(options: OptionSet, code: CoapCode): Boolean {
        val value = options.noResponse ?: return false
        // Refusals come here too, so what is read may be a Block1 of a length it cannot have (RFC 7252 §5.4.3).
        if (options.first(CoapOptions.BLOCK1.number)?.isWellFormed == true && options.block1?.more == true) return false
        val mask = when (code.codeClass) {
            2 -> 0x02
            4 -> 0x08
            5 -> 0x10
            else -> 0
        }
        return value and mask != 0
    }

    // ---------------------------------------------------------------- notifications

    /**
     * A notification for [observation] with the resource's current state (RFC 7641 §4.2): the handler's
     * 2.xx response with a new Observe value, the first block if it is large (RFC 7959 §2.6), protected
     * with the registration's context. Null when there is nothing for the caller to send: the observation ended or was
     * replaced while the handler ran; it ends now, with the last message its client gets if it gets one ([end]), since
     * the client may not have the state any more ([endIfRevoked]), the response is no 2.xx, or it is in another
     * Content-Format than the registration's; or, for an observation registered with Q-Block, a 2.xx body went out as a
     * Q-Block2 body of [type] ([QBlockServer.notify]; RFC 9177 §4.5). The caller holds the observation's lock.
     */
    internal suspend fun notification(observation: ServerObservation, type: CoapMessageType): CoapMessage? {
        if (!observation.isActive || endIfRevoked(observation)) return null
        val resource = observation.resource
        // Before the handler runs: a state that the proxy got meanwhile is one more change, and another notification.
        val isLast = (resource as? ProxiedResource)?.hasEnded == true
        val context = RequestContext(
            observation.request, observation.peer, observation.identity, resource, inbound = null, observation.peerIdentity, entityTags,
        )
        var response = acceptable(resource, observation.request.options, invoke(resource, context))
        // RFC 7641 §4.2: a server that cannot go on in the Content-Format of the first response SHOULD send 4.06.
        if (response.isSuccess && !observation.keepsFormat(response)) {
            response = CoapResponse.error(CoapCode.NOT_ACCEPTABLE)
        }
        // RFC 7641 §4.3.2: a 2.03 instead of a representation the client named. Not in Q-Block, whose notifications are bodies.
        if (observation.qBlockSize == null) response = entityTags.validated(observation.request, response)
        if (response.isSuccess && !isLast) response = response.withOptions { observe(resource.nextSequence()) }
        // The handler took its time, and meanwhile the client may have registered again on this token (RFC 7641 §3.3.1)
        // or ended the observation. This state is older than what it got since, but as the newest message it would
        // replace that (§4.5). Asked with the number in hand: a registration from here on takes a higher one.
        if (!observation.isActive) return null
        val limits = observation.link.limits
        if (observation.qBlockSize != null && response.isSuccess) {
            response = qBlockOf(observation.unprotected, observation.link)
                .notify(observation, type, response, limits) ?: return null
        } else {
            val requested = observation.blockSize?.let { Blockwise.block(0, false, it) }
            response = transfersOf(observation.unprotected, observation.link, resource)
                .serve(observation.operationKey, observation.token, requested, response, reserve, endpoint.now(), limits)
        }
        if (!response.isSuccess || isLast) {
            // The handler's error, a 4.06, or block-wise's 5.00 for a representation that fits no block: the client's
            // observation ends with it, so the server's does too. So it does behind a proxy, whose server ended it.
            end(observation, response, ObserverRemoved.Reason.ERROR_RESPONSE, "notification ${response.code}")
            return null
        }
        return protect(observation, response.toMessage(observation.token))
    }

    /**
     * Ends [observation] when its client may not have the resource's state any more, and says whether it did. Its
     * security context may have been withdrawn since the registration: then it ends silently ([endIfContextGone]). So may
     * its right (ADR 0008): the policy that governs the resource now is asked about the registration's request, and the
     * client gets what a request would get now. A policy that fails permits nothing. The caller holds the
     * observation's lock.
     */
    internal suspend fun endIfRevoked(observation: ServerObservation): Boolean {
        if (endIfContextGone(observation)) return true
        val proxied = observation.resource as? ProxiedResource
        if (proxied != null) return endIfNoTarget(observation, proxied)
        val policy = governing(observation.resource)
        if (policy == null) {
            // Its removal is under way and sends the same, unless this comes first (ObservationRegistry.removed).
            end(observation, CoapResponse(CoapCode.NOT_FOUND), ObserverRemoved.Reason.RESOURCE_REMOVED)
            return true
        }
        val request = observation.request
        val access = AccessRequest(
            request.code, request.options.uriPath, observation.resource,
            observation.peer, observation.identity, observation.peerIdentity,
        )
        val refusal = try {
            refusalBy(policy, access) ?: return false
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.error(e) { "The access policy of ${observation.path} failed; its observer is removed" }
            val error = CoapResponse(CoapCode.INTERNAL_SERVER_ERROR)
            end(observation, error, ObserverRemoved.Reason.ERROR_RESPONSE, "the access policy failed")
            return true
        }
        end(observation, refusal, ObserverRemoved.Reason.ACCESS_REVOKED)
        return true
    }

    /** Like [endIfRevoked] for an observation behind a proxy, whose policy says where its clients get to. */
    private suspend fun endIfNoTarget(observation: ServerObservation, resource: ProxiedResource): Boolean {
        val response = try {
            proxying?.refusalNow(resource) ?: return false
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.error(e) { "The policy of the proxy failed; an observer of ${observation.path} is removed" }
            CoapResponse(CoapCode.INTERNAL_SERVER_ERROR)
        }
        end(observation, response, ObserverRemoved.Reason.ACCESS_REVOKED)
        return true
    }

    /**
     * Removes [observation] for [reason] and sends its client [response] as the last message, without Observe, which
     * tells it that the observation is over (RFC 7641 §3.2, §4.2). It goes Confirmable, in a message of its own behind
     * a notification that is still outstanding, never in place of it: a replacement goes out only when that one times
     * out, so an acknowledgement would lose it. Nothing is sent for an observation that was removed or replaced by
     * then: on the same token, the message would end the one that replaced it. The caller holds the observation's lock.
     */
    internal suspend fun end(
        observation: ServerObservation,
        response: CoapResponse,
        reason: ObserverRemoved.Reason,
        detail: String? = null,
    ) {
        val message = response.withOptions { remove(CoapOptions.OBSERVE.number) }.toMessage(observation.token)
        val outgoing = protect(observation, message) ?: return
        if (!observations.remove(observation, reason, detail)) return
        observation.link.notify(outgoing, confirmable = true, owner = observation, slotHold = null)
    }

    /**
     * [message] protected with the context of the registration, if it had one (RFC 8613 §8.3). Null when that context
     * went while the message was prepared, which ended [observation].
     */
    internal suspend fun protect(observation: ServerObservation, message: CoapMessage): CoapMessage? {
        val unprotected = observation.unprotected ?: return message
        return try {
            unprotected.protectResponse(message)
        } catch (e: MessageSecurityException) {
            if (!endIfContextGone(observation)) throw e
            null
        }
    }

    /**
     * Ends [observation] when its security context is not in force any more, and says whether it did. The client is not
     * told: an error for it is protected like every notification (RFC 8613 §8.3), which would use the withdrawn context,
     * and an unprotected one would prove nothing to it. It learns at its next request, which gets 4.01 (§8.2).
     */
    internal suspend fun endIfContextGone(observation: ServerObservation): Boolean {
        if (observation.unprotected?.isCurrent() != false) return false
        log.debug { "An observation of ${observation.peer} ends without a message: its security context is gone" }
        observations.remove(observation, ObserverRemoved.Reason.SECURITY_CONTEXT_GONE)
        return true
    }

    override fun toString(): String = "CoapServer($endpoint)"

    private companion object {
        const val OBSERVE_REGISTER = 0L
        const val OBSERVE_DEREGISTER = 1L
    }
}
