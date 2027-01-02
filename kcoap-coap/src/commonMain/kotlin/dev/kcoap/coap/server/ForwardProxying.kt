package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.client.ClientObservation
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.SentMessages
import dev.kcoap.coap.client.resolvePeer
import dev.kcoap.coap.client.wantsNoResponse
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.PlatformCsprng
import dev.kcoap.coap.stack.failureOf
import dev.kcoap.common.toHex
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral
import dev.kcoap.transport.PeerIdentity
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.math.ceil
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.DurationUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The [ForwardProxy] of a [server]: finds out which requests are for other servers ([route]), and answers those
 * ([forward]) with what an own client on [ForwardProxy.upstream] gets there. ADR 0026 has the reasons.
 *
 * Everything here starts from a peer's message, so it works on options and addresses that may be anything, and
 * nothing in them is an exception. What it refuses says nothing of the network behind the proxy: one text for each
 * code, and 5.05 for whatever a client may not reach. The reason goes to the log at DEBUG, with the host but without
 * the path.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ForwardProxying(private val server: CoapServer, private val proxy: ForwardProxy, handlers: Job) {
    private val config = proxy.config
    private val log = server.log
    private val scope = CoroutineScope(server.endpoint.scope.coroutineContext + handlers)

    /** What this proxy is called in a 5.08 (RFC 8768 §4). */
    private val name = config.name ?: ("proxy-" + PlatformCsprng.nextBytes(NAME_BYTES).toHex())
    private val slots = ProxySlots(config)
    private val observations = ProxyObservations(config)
    private val messages = ProxyMessages(proxy.upstream, config.verifiesClientAddresses)
    private val addresses = ProxyAddresses(proxy.addresses)

    /**
     * It asks the servers. A 4.01 with an Echo option is for the client, which knows what it asked for, so this one
     * does not answer it.
     */
    private val client = CoapClient(
        proxy.upstream,
        CoapClientConfig {
            resolver = config.resolver
            requestTimeout = config.requestTimeout
            maxResponseBodySize = config.maxResponseBodySize
            echoRetry = false
            // Its clients do so themselves, as often as they want to.
            renewObservations = false
        },
        ProxiedOptions::isRecognizedInResponse,
    )
    private val sequence = AtomicLong(0)

    val exchangeCount: Int get() = slots.size
    val observationCount: Int get() = client.observationsHeld

    fun now(): Duration = server.endpoint.now()

    /** The next Observe value of this proxy, the 24 low bits of a counter (RFC 7641 §4.4). */
    fun nextSequence(): Long = sequence.fetchAndAdd(1) and 0xFFFFFF

    // ---------------------------------------------------------------- where a request goes

    /** What becomes of a request. */
    sealed interface Route {
        /** It is for this server: [message], if not null, is what it says without the options for a proxy. */
        class Local(val message: CoapMessage?) : Route

        /** It goes on. */
        class Forward(val resource: ProxiedResource) : Route

        /** Nothing is done for it. */
        class Refused(val reply: Reply.Single) : Route
    }

    /**
     * Decides about [inbound] before anything else looks at it: its protection, if any, is for the server it names,
     * and so are its outer blocks. Keeps nothing for a request that it refuses.
     */
    suspend fun route(inbound: InboundRequest): Route {
        val message = inbound.message
        val options = message.options
        val received = HopLimit.of(options)
        if (received == HopLimit.INVALID) {
            // RFC 8768 §3: MUST be rejected, by whoever knows the option.
            return refused(CoapResponse.error(CoapCode.BAD_REQUEST, "Hop-Limit out of range"))
        }
        if (CoapOptions.PROXY_URI.number !in options && CoapOptions.PROXY_SCHEME.number !in options) {
            return Route.Local(null)
        }
        if (!ProxiedOptions.hasReadableTarget(options)) return badOption(options)
        val target = when (val found = addresses.targetOf(options, inbound.peer)) {
            ProxyAddresses.Target.Ambiguous ->
                return refused(CoapResponse.error(CoapCode.BAD_REQUEST, "Uri-Host or Uri-Port is missing"))
            ProxyAddresses.Target.Unknown -> return notForwarded(inbound, "its target is not a CoAP URI")
            is ProxyAddresses.Target.Known -> found.uri
        }
        // RFC 7252 §5.7.2: the proxy "MUST treat the request as a local (non-proxied) request".
        if (addresses.isOwn(target)) return Route.Local(localized(message, target))
        if (target.scheme != CoapScheme.COAP) return notForwarded(inbound, "${target.scheme.scheme} is not forwarded")
        if ('%' in target.host) return notForwarded(inbound, "the target has a zone")
        val literal = IpLiteral.parse(target.host)
        if (literal != null && ProxyAddressRules.isNeverPermitted(literal)) {
            return notForwarded(inbound, "no request goes to ${target.authorityText}")
        }
        if (ProxiedOptions.refusedIn(options).isNotEmpty()) return badOption(options)
        val hasOscore = CoapOptions.OSCORE.number in options
        val request = ProxyRequest(message.code, target, inbound.peer, inbound.peerIdentity, hasOscore)
        if (!proxy.policy.permitsTarget(request)) {
            return notForwarded(inbound, "the policy refuses ${target.authorityText}")
        }
        // RFC 8768 §3: decremented before forwarding, and MUST NOT be forwarded at 0. After the policy, so that the
        // event has only targets that it permits, and not any text that somebody sends.
        val hopLimit = received?.minus(1) ?: config.initialHopLimit
        if (hopLimit == 0) {
            loops(inbound.peer, "the Hop-Limit of a request to ${target.authorityText} is used up")
            return refused(CoapResponse.error(CoapCode.HOP_LIMIT_REACHED, name).withOptions { maxAge(0) })
        }
        val isUnverified = !isAddressKnown(inbound, options)
        if (isUnverified && !hasOscore && config.verifiesClientAddresses) {
            return Route.Refused(server.challengeForwarding(inbound))
        }
        // Not after its body came: its blocks would be kept for a request that goes nowhere.
        if (isUnverified && config.maxUnverifiedExchanges == 0) {
            return refused(limited(inbound.peer, Limit.PROXIED_EXCHANGES))
        }
        return Route.Forward(ProxiedResource(this, request, hopLimit, isUnverified, server.root))
    }

    /**
     * Whether the source of [inbound] is known not to be forged: by its link, or since its client returned an Echo
     * value.
     */
    private suspend fun isAddressKnown(inbound: InboundRequest, options: OptionSet): Boolean =
        inbound.link.capabilities.verifiesAddress || inbound.peerIdentity != PeerIdentity.None ||
            server.addressVerification.verify(inbound.peer, options.echo, now())

    /** [message] as if its client had asked this server for [target] itself. */
    private fun localized(message: CoapMessage, target: CoapUri): CoapMessage = message.toBuilder().apply {
        options {
            if (CoapOptions.PROXY_URI.number in message.options) {
                for (option in URI_OPTIONS) remove(option)
                addAll(target.toOptions())
            }
            remove(CoapOptions.PROXY_URI.number)
            remove(CoapOptions.PROXY_SCHEME.number)
        }
    }.build()

    // ---------------------------------------------------------------- forwarding

    /**
     * Answers the request of [context] with what the server of [resource] says, within
     * [ForwardProxyConfig.exchangeTimeout]. Its place among the requests in progress may go to another client
     * meanwhile ([ProxySlots]).
     */
    suspend fun forward(resource: ProxiedResource, context: RequestContext): CoapResponse {
        // Until its server agrees: then the client becomes an observer (RFC 7641 §5).
        resource.isObservable = false
        val work = Job(currentCoroutineContext()[Job])
        val slot = ProxySlots.Slot(context.peer, resource.isUnverified, work)
        try {
            slots.take(slot)?.let { return limited(context.peer, it) }
            // The policy may have taken its time. Asked now that [forget] finds the place, so that one of the two
            // sees it.
            if (context.link?.hasEnded == true) return busy()
            return withContext(work + SentMessages { sending(resource) }) {
                withTimeoutOrNull(config.exchangeTimeout) { exchange(resource, context, slot) }
                    ?: failed(CoapCode.GATEWAY_TIMEOUT, resource, "no whole answer within ${config.exchangeTimeout}")
            }
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            when (slot.end) {
                null -> throw e
                ProxySlots.End.GAVE_WAY -> report(context.peer, Limit.PROXIED_EXCHANGES)
                // Nobody gets the answer.
                ProxySlots.End.CLIENT_IS_GONE -> Unit
            }
            return failed(CoapCode.SERVICE_UNAVAILABLE, resource, "it gave its place to another request")
        } finally {
            work.cancel()
            withContext(NonCancellable) { slots.free(slot) }
        }
    }

    /** A message for [resource] is about to go to its server. */
    private suspend fun sending(resource: ProxiedResource) {
        val isPermitted = messages.count(resource.client, checkNotNull(resource.destination))
        if (!isPermitted) {
            report(resource.request.peer, Limit.PROXIED_MESSAGES_PER_CLIENT)
            throw CoapException("A client's share of the messages is used", CoapException.Reason.IDENTIFIERS_EXHAUSTED)
        }
        resource.wentOut = true
    }

    private suspend fun exchange(
        resource: ProxiedResource,
        context: RequestContext,
        slot: ProxySlots.Slot,
    ): CoapResponse {
        val destination = destinationOf(resource) ?: return notForwarded()
        resource.destination = destination
        slots.assign(slot, destination)?.let { return limited(context.peer, it) }
        messages.waitOf(resource.client, destination)?.let { wait ->
            report(context.peer, Limit.PROXIED_MESSAGES_PER_CLIENT)
            if (messages.isShared(resource.client)) return busy(wait)
            return CoapResponse.tooManyRequests(atLeastASecond(wait))
        }
        val time = now()
        val received = context.message
        val echo = received.options.echo
        val isOwnEcho = echo != null && server.addressVerification.isOwn(context.peer, echo, time)
        fun message(observe: Long?) =
            ProxiedOptions.request(received, resource.request.target, destination, resource.hopLimit, observe) {
                isOwnEcho
            }
        return try {
            deregistered(resource, context, ::message)?.let { return translated(it, resource) }
            when {
                registers(received) -> observe(resource, context, destination, ::message)
                received.options.wantsNoResponse -> {
                    // Mostly there is none. One that tells the client something all the same goes to it like any other.
                    val answer = client.sendSilently(destination, message(null), confirmable = true)
                    answer?.let { translated(it, resource) } ?: CoapResponse(CoapCode.CHANGED)
                }
                else -> translated(client.send(destination, message(null), confirmable = true), resource)
            }
        } catch (thrown: Throwable) {
            failed(failureOf(thrown), resource)
        }
    }

    private fun registers(request: CoapMessage): Boolean =
        request.options.observe == OBSERVE_REGISTER && isObserveMethod(request) &&
            (request.options.block2?.number ?: 0L) == 0L && !request.options.wantsNoResponse

    private fun isObserveMethod(request: CoapMessage) = request.code == CoapCode.GET || request.code == CoapCode.FETCH

    /**
     * The observation that [request], which is for [resource], ends under OSCORE as far as the proxy can see: the one
     * that its client has on the same token (RFC 7641 §3.6), at the same server. Null when there is none, and the
     * request is one like any other.
     */
    suspend fun deregisteredBy(request: CoapMessage, resource: ProxiedResource): ServerObservation? {
        if (!isDeregistration(request, resource)) return null
        val observer = server.observations.of(resource.request.peer, request.token) ?: return null
        val observed = (observer.resource as? ProxiedResource)?.request ?: return null
        val isSame = observed.hasOscore && observed.target.authorityText == resource.request.target.authorityText
        return if (isSame) observer else null
    }

    private fun isDeregistration(request: CoapMessage, resource: ProxiedResource): Boolean {
        if (!resource.request.hasOscore || request.options.observe != OBSERVE_DEREGISTER) return false
        // The last block of a body, or the first of an answer, stands for the whole.
        val isPart = request.options.block1?.more == true || (request.options.block2?.number ?: 0L) != 0L
        return !isPart && isObserveMethod(request)
    }

    /**
     * Keeps the registration on the token of [request], which [resource] forwarded, from being added if [request] is a
     * deregistration under OSCORE that overtook it. Only where nobody but the client can have sent it: there the client
     * has no other way to end the observation later (RFC 8323 §7.4), while over UDP it has the Reset (RFC 7641 §3.6).
     */
    suspend fun overtake(request: InboundRequest, resource: ProxiedResource) {
        val message = request.message
        if (!request.link.isFromPeer || !isDeregistration(message, resource)) return
        // One that is established is for another server, or [deregisteredBy] would have found it.
        if (server.observations.of(request.peer, message.token) != null) return
        val reason = EndpointEvent.ObserverRemoved.Reason.DEREGISTERED
        server.observations.remove(request.peer, message.token, identity = null, reason)
    }

    /**
     * The server's answer to the request of [context] when that is a [deregistration][deregisteredBy], else null.
     * Nobody but the client can make one that the server takes (RFC 8613 §4.1.3.5.1), and it has to come on the token
     * that the server knows. That is the token of the observation, so the request goes there only if its policy was
     * asked about the address that is observed. What becomes of the observation here is decided after the answer
     * ([settle]).
     */
    private suspend fun deregistered(
        resource: ProxiedResource,
        context: RequestContext,
        message: (observe: Long?) -> CoapMessage,
    ): CoapResponse? {
        val observed = deregisteredBy(context.message, resource)?.resource as? ProxiedResource ?: return null
        val observation = observed.observation?.takeIf { observed.destination == resource.destination } ?: return null
        val deregistration = message(OBSERVE_DEREGISTER)
        if (!fitsOneMessage(deregistration, observation.peer)) return null
        sending(resource)
        return observation.deregisterWith(deregistration)
    }

    /**
     * Ends what [observer] observes under OSCORE if it was its client that sent the [deregistration][deregisteredBy],
     * which is answered by now, or refused.
     *
     * The answer does not say so, whether it is protected or not. A server that lost its keys refuses the client's own
     * deregistration without protection. And it protects its answer to anybody whose request it takes, or challenges
     * (RFC 8613 Appendix B.2), and somebody may send one of those with the address and the token of the client.
     *
     * Where the link knows who sends, nobody else can have done that. Over UDP the client is asked: it gets the last
     * notification once more, Confirmable. If it ended the observation it answers with a Reset (RFC 7641 §3.6), and if
     * it is gone with nothing, both of which end it. If it still observes, it knows that notification and only
     * acknowledges it.
     *
     * The answer may have been lost, or the question overtaken it, and then the client still waits and acknowledges
     * too. So it is asked again when it has the answer for sure, or has given up (RFC 7252 §4.8.2, MAX_TRANSMIT_SPAN).
     * Until then more deregistrations only put that off: whoever forges them has two messages sent to the client in
     * that time, and not one for each.
     */
    suspend fun settle(observer: ServerObservation) {
        if (observer.isFromClient) {
            server.observations.remove(observer, EndpointEvent.ObserverRemoved.Reason.DEREGISTERED)
            return
        }
        val observed = observer.resource as ProxiedResource
        val question = scope.launch {
            delay(server.endpoint.parameters.maxTransmitSpan)
            observed.notifyObservers()
        }
        val earlier = observed.question.exchange(question)
        if (earlier?.isActive != true) observed.notifyObservers()
        earlier?.cancel()
        // The observation may have ended before there was this question to cancel ([ProxiedResource.onUnobserved]).
        if (!observer.isActive) question.cancel()
    }

    private suspend fun fitsOneMessage(request: CoapMessage, destination: Endpoint): Boolean =
        Blockwise.fits(Blockwise.withLongestToken(request), client.limits(destination), reserve = 0)

    /**
     * Where the request of [resource] goes, or null when it does not. The name is looked up now, and only this
     * address is used, so that whoever owns the name cannot have another one checked than the one that gets the
     * request.
     */
    private suspend fun destinationOf(resource: ProxiedResource): Endpoint.Udp? {
        val request = resource.request
        val found = try {
            withTimeoutOrNull(LOOKUP_TIMEOUT) { client.resolvePeer(request.target) }
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.debug { "Not forwarded for ${request.peer}: ${oneLine(e.message)}" }
            return null
        }
        val address = found as? Endpoint.Udp
        val bytes = address?.let { IpLiteral.parse(it.host) }
        val isPermitted = address != null && bytes != null && !ProxyAddressRules.isNeverPermitted(bytes) &&
            !addresses.isOwn(address) && proxy.policy.permitsAddress(request, address)
        if (isPermitted) return address
        log.debug { "Not forwarded for ${request.peer}: ${request.target.authorityText} led to $found" }
        return null
    }

    /**
     * The answer that ends what [resource] observes when the policy does not permit it any more, else null: who may
     * use the proxy, and for what, may change while an observation goes on.
     */
    suspend fun refusalNow(resource: ProxiedResource): CoapResponse? {
        val destination = resource.destination ?: return notForwarded()
        val policy = proxy.policy
        val isPermitted = policy.permitsTarget(resource.request) && policy.permitsAddress(resource.request, destination)
        return if (isPermitted) null else notForwarded()
    }

    // ---------------------------------------------------------------- Observe (RFC 7641 §5)

    /**
     * Has [resource] observe the server, whose answer this returns. The proxy registers once for all clients that ask
     * the same (§5 MUST). A client that joins gets no old state: it has a GET or FETCH of its own, without Observe, and
     * hears of what comes after. When the state the others have is past its Max-Age, the proxy registers again, since
     * the server may have forgotten it.
     *
     * What the others hear while that GET is under way comes to the client after its answer, also when it is the older
     * of the two. The proxy cannot tell which one the server read first, and if it left out the newer one, the client
     * could keep an old state for good.
     *
     * A client that cannot be an observer gets its answer all the same. Not so under OSCORE: there the request says
     * "observe" also inside, where the proxy cannot take it back (RFC 8613 §4.1.3.5.1), so the server would register
     * and the client would wait for notifications that never come. That one is refused instead.
     */
    private suspend fun observe(
        resource: ProxiedResource,
        context: RequestContext,
        destination: Endpoint.Udp,
        message: (observe: Long?) -> CoapMessage,
    ): CoapResponse {
        val hasOscore = resource.request.hasOscore
        suspend fun once() = translated(client.send(destination, message(null), confirmable = true), resource)
        val registration = client.toldApart(message(OBSERVE_REGISTER))
        // The body of a FETCH that takes blocks cannot register (CoapClient.observe).
        if (!fitsOneMessage(registration, destination)) {
            return if (hasOscore) error(CoapCode.REQUEST_ENTITY_TOO_LARGE, "Too large to observe with") else once()
        }
        val link = context.link
        if (hasOscore && (link == null || !server.hasPlaceFor(link, context.message.token, resource))) return busy()
        // What the client observes on this token ends for it once this one is answered, and all of it if it is alone.
        val previous = (server.observations.of(context.peer, context.message.token)?.resource as? ProxiedResource)
            ?.observation
        val observation = client.acquire(
            destination, registration, confirmable = true, identity = resource.takeIf { isItsOwn(registration) },
            holder = resource.client,
        ) { held ->
            val staying = held.filter { it !== previous || it.holders.size > 1 }
            observations.makeRoom(staying, destination, resource.client, proxy.upstream.now())
        }
        if (observation == null) {
            report(context.peer, Limit.PROXIED_OBSERVATIONS)
            return if (hasOscore) busy() else once()
        }
        val joins = observation.events.replayCache.isNotEmpty()
        val held = observation.latest
        if (held != null && proxy.upstream.now() - held.at >= held.response.options.maxAge.seconds) observation.renew()
        val collector = scope.launch { observation.events.collect { take(resource, it) } }
        resource.follow(ProxiedResource.Subscription(observation, collector))
        if (!joins) sending(resource)
        resource.first.await()
        val answer = if (joins) once() else resource.current(now())
        resource.isObservable = !resource.hasEnded
        val claimsToObserve = CoapOptions.OSCORE.number in answer.options && answer.payloadSize > MAX_NOTIFICATION
        return if (claimsToObserve) error(CoapCode.BAD_GATEWAY, BAD_ANSWER) else answer
    }

    /**
     * Whether nobody else may share [registration]: under OSCORE, as only its client can read the notifications, and
     * the server has to see each one, replayed ones too (RFC 8613 §7.4). And where it says more than what tells
     * registrations apart ([dev.kcoap.coap.stack.OperationKey]): one client would choose what the others are told. A
     * GET with a body does so too, but [CoapClient.toldApart] sees to that.
     */
    private fun isItsOwn(registration: CoapMessage): Boolean =
        CoapOptions.OSCORE.number in registration.options || registration.options.ifNoneMatch

    /** Takes note of what came of an observation for [resource]. */
    private fun take(resource: ProxiedResource, event: ClientObservation.Event) {
        when (event) {
            is ClientObservation.Event.Notification -> {
                val response = translated(event.response, resource)
                // Without the protection that the registration had, it is not from the server, as far as the client
                // can tell.
                val isForeign = resource.request.hasOscore && CoapOptions.OSCORE.number !in response.options
                val isLast = isForeign || response.payloadSize > MAX_NOTIFICATION || !response.isSuccess
                val isUseless = isForeign && resource.first.isCompleted
                val passed = if (isUseless) error(CoapCode.BAD_GATEWAY, BAD_ANSWER) else response
                // It may have come before this client did. The endpoints have a clock each, which started with them.
                val age = proxy.upstream.now() - event.at
                resource.update(passed, now() - age, isLast, event.isNews)
            }
            is ClientObservation.Event.Final -> resource.update(
                translated(event.response, resource), now(), isLast = true,
            )
            is ClientObservation.Event.Failure -> {
                val cause = asException(event.cause)
                if (cause === ProxyObservations.GAVE_WAY) report(resource.request.peer, Limit.PROXIED_OBSERVATIONS)
                resource.update(failed(cause, resource), now(), isLast = true)
            }
        }
    }

    private fun asException(cause: Throwable): Exception = cause as? Exception ?: IllegalStateException(cause)

    /** [holder] is no client of [observation] any more, which ends with the last one. */
    fun leave(observation: ClientObservation, holder: ProxyClient) {
        proxy.upstream.launchGuarded("end a forwarded observation") {
            withContext(NonCancellable) { client.release(observation, holder) }
        }
    }

    /** [peer] is gone, and with it everybody who waits for the answers to its requests. */
    suspend fun forget(peer: Endpoint) {
        slots.forget(peer)
    }

    // ---------------------------------------------------------------- answers

    /** [response] of a server as it goes to the client, or a 5.02 in its place. */
    private fun translated(response: CoapResponse, resource: ProxiedResource): CoapResponse {
        val passed = ProxiedOptions.response(response)
        if (passed == null) {
            log.debug { "A ${response.code} with options that are unsafe to forward" }
            return error(CoapCode.BAD_GATEWAY, BAD_ANSWER)
        }
        if (passed.code != CoapCode.HOP_LIMIT_REACHED) return passed
        return HopLimit.relayed(passed, name) ?: run {
            loops(resource.request.peer, "a 5.08 for a request to ${resource.label} has this proxy's name")
            error(CoapCode.BAD_GATEWAY, BAD_ANSWER)
        }
    }

    /** What a client gets when its request to the server of [resource] failed with [cause]. */
    private fun failed(cause: Exception, resource: ProxiedResource): CoapResponse {
        val code = when ((cause as? CoapException)?.reason) {
            CoapException.Reason.RESPONSE_TIMEOUT, CoapException.Reason.TRANSMISSION_TIMEOUT -> CoapCode.GATEWAY_TIMEOUT
            CoapException.Reason.MESSAGE_TOO_LARGE -> CoapCode.REQUEST_ENTITY_TOO_LARGE
            CoapException.Reason.IDENTIFIERS_EXHAUSTED, CoapException.Reason.CLOSED,
            CoapException.Reason.TRANSPORT_UNAVAILABLE,
            -> CoapCode.SERVICE_UNAVAILABLE
            else -> CoapCode.BAD_GATEWAY
        }
        return failed(code, resource, cause.message.orEmpty())
    }

    private fun failed(code: CoapCode, resource: ProxiedResource, detail: String): CoapResponse {
        log.debug { "$code for ${resource.request.peer} from ${resource.label}: ${oneLine(detail)}" }
        return when (code) {
            CoapCode.GATEWAY_TIMEOUT -> error(code, NO_ANSWER)
            CoapCode.BAD_GATEWAY -> error(code, BAD_ANSWER)
            // RFC 7252 §5.9.3.4: with Max-Age it has the client send the request again. Not one that the server may
            // have acted on already, and would act on twice.
            CoapCode.SERVICE_UNAVAILABLE -> {
                val mayHaveRun = resource.wentOut && !isIdempotent(resource.request)
                if (mayHaveRun) error(CoapCode.GATEWAY_TIMEOUT, NO_ANSWER) else busy()
            }
            else -> error(code, null)
        }
    }

    /**
     * Whether a request has the same effect if it comes twice (RFC 7252 §5.1, RFC 8132 §2, §3); under OSCORE as far
     * as it shows.
     */
    private fun isIdempotent(request: ProxyRequest): Boolean = request.method in IDEMPOTENT

    /** [text], in which there may be something of a peer's, without line breaks and what else a log should not have. */
    private fun oneLine(text: String?): String =
        text.orEmpty().map { if (it.isISOControl()) ' ' else it }.joinToString("")

    /** An error of the proxy itself, which no cache keeps for the next request (RFC 7252 §5.9.3). */
    private fun error(code: CoapCode, diagnostic: String?) =
        CoapResponse.error(code, diagnostic).withOptions { maxAge(0) }

    fun busy(retryAfter: Duration = RETRY_AFTER): CoapResponse =
        CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE, "The proxy is busy").withOptions {
            maxAge(atLeastASecond(retryAfter).inWholeSeconds)
        }

    /** [wait] in whole seconds, not shorter: sooner it is no use. */
    private fun atLeastASecond(wait: Duration): Duration =
        ceil(wait.toDouble(DurationUnit.SECONDS)).toLong().coerceAtLeast(1).seconds

    private fun report(peer: Endpoint, limit: Limit) {
        server.endpoint.report(EndpointEvent.LimitReached(peer, limit))
    }

    private fun limited(peer: Endpoint, limit: Limit): CoapResponse {
        report(peer, limit)
        return if (limit == Limit.PROXIED_EXCHANGES_PER_CLIENT) CoapResponse.tooManyRequests(RETRY_AFTER) else busy()
    }

    private fun notForwarded(): CoapResponse =
        error(CoapCode.PROXYING_NOT_SUPPORTED, "This proxy does not forward this request")

    private fun notForwarded(inbound: InboundRequest, why: String): Route {
        log.debug { "Not forwarded for ${inbound.peer}: $why" }
        return refused(notForwarded())
    }

    private fun badOption(options: OptionSet): Route {
        val numbers = ProxiedOptions.refusedIn(options).joinToString()
        return refused(CoapResponse.error(CoapCode.BAD_OPTION, "Options that are unsafe to forward: $numbers"))
    }

    private fun refused(response: CoapResponse): Route = Route.Refused(Reply.Single(response))

    private fun loops(peer: Endpoint, detail: String) {
        log.debug { "Requests may go round in a circle: $detail (RFC 8768)" }
        server.endpoint.report(EndpointEvent.ProxyLoop(peer, detail))
    }

    private companion object {
        const val OBSERVE_REGISTER = 0L
        const val OBSERVE_DEREGISTER = 1L
        const val NAME_BYTES = 4
        const val BAD_ANSWER = "No usable answer from the server"
        const val NO_ANSWER = "No answer from the server"

        /** The largest notification the proxy keeps. */
        const val MAX_NOTIFICATION = 65_536

        /** When a client may try again that came at a limit. */
        val RETRY_AFTER = 5.seconds

        /** A resolver has its own limit, which is shorter; this is for one that has none. */
        val LOOKUP_TIMEOUT = 30.seconds

        val IDEMPOTENT = setOf(CoapCode.GET, CoapCode.FETCH, CoapCode.PUT, CoapCode.DELETE, CoapCode.IPATCH)

        val URI_OPTIONS = listOf(
            CoapOptions.URI_HOST, CoapOptions.URI_PORT, CoapOptions.URI_PATH, CoapOptions.URI_QUERY,
        ).map { it.number }
    }
}
