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
import dev.kcoap.coap.client.resolvePeer
import dev.kcoap.coap.client.wantsNoResponse
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.coap.stack.ExchangeKey
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.PeerLink
import dev.kcoap.coap.stack.PlatformCsprng
import dev.kcoap.coap.stack.failureOf
import dev.kcoap.common.toHex
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.TransportKind
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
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
        },
        ProxiedOptions::isRecognizedInResponse,
    )
    private val sequence = AtomicLong(0)

    /** The proxy's addresses as IP addresses, which no name leads to. */
    private val ownAddresses: Set<Endpoint> = proxy.addresses
        .filter { it.scheme == CoapScheme.COAP && IpLiteral.canonical(it.host) != null }
        .map { Endpoint.Udp(it.host, it.port) }.toSet()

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
        val target = when (val found = targetOf(options, inbound.link)) {
            Target.Ambiguous ->
                return refused(CoapResponse.error(CoapCode.BAD_REQUEST, "Uri-Host or Uri-Port is missing"))
            Target.Unknown -> return notForwarded(inbound, "its target is not a CoAP URI")
            is Target.Known -> found.uri
        }
        // RFC 7252 §5.7.2: the proxy "MUST treat the request as a local (non-proxied) request".
        if (isOwn(target)) return Route.Local(localized(message, target))
        if (target.scheme != CoapScheme.COAP) return notForwarded(inbound, "${target.scheme.scheme} is not forwarded")
        if ('%' in target.host) return notForwarded(inbound, "the target has a zone")
        val literal = IpLiteral.parse(target.host)
        if (literal != null && ProxyAddressRules.isNeverPermitted(literal)) {
            return notForwarded(inbound, "no request goes to ${target.host}")
        }
        if (ProxiedOptions.refusedIn(options).isNotEmpty()) return badOption(options)
        val hasOscore = CoapOptions.OSCORE.number in options
        val request = ProxyRequest(message.code, target, inbound.peer, inbound.peerIdentity, hasOscore)
        if (!proxy.policy.permitsTarget(request)) {
            return notForwarded(inbound, "the policy refuses ${authorityOf(target)}")
        }
        // RFC 8768 §3: decremented before forwarding, and MUST NOT be forwarded at 0. After the policy, so that the
        // event has only targets that it permits, and not any text that somebody sends.
        val hopLimit = received?.minus(1) ?: config.initialHopLimit
        if (hopLimit == 0) {
            loops(inbound.peer, "the Hop-Limit of a request to ${authorityOf(target)} is used up")
            return refused(CoapResponse.error(CoapCode.HOP_LIMIT_REACHED, name).withOptions { maxAge(0) })
        }
        val isUnverified = !isAddressKnown(inbound, options)
        if (isUnverified && !hasOscore && config.verifiesClientAddresses) {
            return Route.Refused(server.challengeForwarding(inbound))
        }
        val resource = ProxiedResource(this, request, hopLimit, isUnverified, server.root)
        endsWhatItNames(inbound, resource)
        return Route.Forward(resource)
    }

    /**
     * Whether the source of [inbound] is known not to be forged: by its link, or since its client returned an Echo
     * value.
     */
    private suspend fun isAddressKnown(inbound: InboundRequest, options: OptionSet): Boolean =
        inbound.link.capabilities.verifiesAddress || inbound.peerIdentity != PeerIdentity.None ||
            server.addressVerification.verify(inbound.peer, options.echo, now())

    /**
     * A deregistration under OSCORE ends the observation that the proxy has for this client and token, and no other
     * request can (RFC 8613 §4.1.3.5.1), so [resource] gets that observation before the server forgets it.
     */
    private suspend fun endsWhatItNames(inbound: InboundRequest, resource: ProxiedResource) {
        if (!resource.request.hasOscore || inbound.message.options.observe != OBSERVE_DEREGISTER) return
        val observed = server.observations.resourceOf(inbound.peer, inbound.message.token) as? ProxiedResource ?: return
        if (observed.request.hasOscore) observed.handOver(resource)
    }

    private sealed interface Target {
        class Known(val uri: CoapUri) : Target

        /** The request names no server that this proxy could know. */
        data object Unknown : Target

        /** The request leaves out what the proxy cannot fill in. */
        data object Ambiguous : Target
    }

    /**
     * The URI that a request on [link] asks for: its Proxy-Uri, which takes precedence over Uri-Host, Uri-Port,
     * Uri-Path and Uri-Query (RFC 7252 §5.10.2 MUST), or the one its options make with Proxy-Scheme as the scheme.
     * What those leave out is the address the client sent the request to (§6.5). Neither the transports nor a NAT say
     * which that was, so it is one of [ForwardProxy.addresses] for the client's transport, and a port only where
     * these have a single one.
     */
    private fun targetOf(options: OptionSet, link: PeerLink): Target {
        val proxyUri = options.proxyUri
        val uri = if (proxyUri != null) {
            CoapUri.parseOrNull(proxyUri)
        } else {
            val scheme = options.proxyScheme?.let { CoapScheme.fromScheme(it.lowercase()) } ?: return Target.Unknown
            val reached = proxy.addresses.filter { it.scheme.kind == link.peer.kind }
            // Without a Uri-Host it is this proxy itself that is meant, at one address or another.
            val own = reached.firstOrNull { it.port == options.uriPort } ?: reached.firstOrNull()
            val at = own.takeIf { options.uriHost == null }
            val ports = if (at != null) listOf(at.port) else reached.map { it.port }.distinct()
            if ((options.uriHost == null && at == null) || (options.uriPort == null && ports.size > 1)) {
                return Target.Ambiguous
            }
            val host = at?.let { hostOf(it) }.orEmpty()
            CoapUri.fromOptionsOrNull(scheme, host, ports.firstOrNull() ?: scheme.defaultPort, options)
        }
        if (uri == null) return Target.Unknown
        return Target.Known(CoapUri(uri.scheme, hostOf(uri), uri.port, uri.pathSegments, uri.querySegments))
    }

    private val Endpoint.kind: TransportKind
        get() = when (this) {
            is Endpoint.Tcp -> TransportKind.BYTE_STREAM
            is Endpoint.WebSocket -> TransportKind.MESSAGE_STREAM
            is Endpoint.Udp, is Endpoint.Secure, is Endpoint.Opaque -> TransportKind.DATAGRAM
        }

    /** The host in the one form in which equal ones are equal (RFC 7252 §6.6). */
    private fun hostOf(uri: CoapUri): String = IpLiteral.canonical(uri.host) ?: uri.host.lowercase()

    private fun isOwn(target: CoapUri): Boolean =
        proxy.addresses.any { it.scheme == target.scheme && it.port == target.port && hostOf(it) == target.host }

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
            return withContext(work) {
                withTimeoutOrNull(config.exchangeTimeout) { exchange(resource, context, slot) }
                    ?: failed(CoapCode.GATEWAY_TIMEOUT, resource, "no whole answer within ${config.exchangeTimeout}")
            }
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            return when (slot.end) {
                null -> throw e
                ProxySlots.End.GAVE_WAY -> limited(context.peer, Limit.PROXIED_EXCHANGES)
                // Nobody gets it.
                ProxySlots.End.CLIENT_IS_GONE -> busy()
            }
        } finally {
            work.cancel()
            withContext(NonCancellable) { slots.free(slot) }
        }
    }

    private suspend fun exchange(
        resource: ProxiedResource,
        context: RequestContext,
        slot: ProxySlots.Slot,
    ): CoapResponse {
        val destination = destinationOf(resource) ?: return notForwarded()
        resource.destination = destination
        slots.assign(slot, destination)?.let { return limited(context.peer, it) }
        val time = now()
        val received = context.message
        val echo = received.options.echo
        val isOwnEcho = echo != null && server.addressVerification.isOwn(context.peer, echo, time)
        fun message(observe: Long?) =
            ProxiedOptions.request(received, resource.request.target, destination, resource.hopLimit, observe) {
                isOwnEcho
            }
        return try {
            val ending = resource.ending
            when {
                ending != null -> translated(ending.observation.endWith(message(OBSERVE_DEREGISTER)), resource)
                registers(received) -> observe(resource, context, destination, ::message)
                received.options.wantsNoResponse ->
                    // Its response is left out in any case, so what it is matters only to an event.
                    client.sendSilently(
                        destination, message(null), confirmable = true,
                    ) ?: CoapResponse(CoapCode.CHANGED)
                else -> translated(client.send(destination, message(null), confirmable = true), resource)
            }
        } catch (thrown: Throwable) {
            failed(failureOf(thrown), resource)
        }
    }

    private fun registers(request: CoapMessage): Boolean =
        request.options.observe == OBSERVE_REGISTER &&
            (request.code == CoapCode.GET || request.code == CoapCode.FETCH) &&
            (request.options.block2?.number ?: 0L) == 0L && !request.options.wantsNoResponse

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
            log.debug { "Not forwarded for ${request.peer}: ${e.message}" }
            return null
        }
        val address = found as? Endpoint.Udp
        val bytes = address?.let { IpLiteral.parse(it.host) }
        val isPermitted = address != null && bytes != null && !ProxyAddressRules.isNeverPermitted(bytes) &&
            address !in ownAddresses && proxy.policy.permitsAddress(request, address)
        if (isPermitted) return address
        log.debug { "Not forwarded for ${request.peer}: ${authorityOf(request.target)} led to $found" }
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
     * the server may have forgotten it. Under OSCORE nobody can join, as only the client can read the notifications.
     */
    private suspend fun observe(
        resource: ProxiedResource,
        context: RequestContext,
        destination: Endpoint.Udp,
        message: (observe: Long?) -> CoapMessage,
    ): CoapResponse {
        val registration = message(OBSERVE_REGISTER)
        val alone = if (resource.request.hasOscore) ExchangeKey(context.peer, context.message.token.toHex()) else null
        suspend fun once() = translated(client.send(destination, message(null), confirmable = true), resource)
        // The body of a FETCH that takes blocks cannot register (CoapClient.observe).
        if (!Blockwise.fits(Blockwise.withLongestToken(registration), client.limits(destination), reserve = 0)) {
            return once()
        }
        val observation = client.acquire(destination, registration, confirmable = true, identity = alone) {
            makeRoom(it, destination)
        }
        if (observation == null) {
            server.endpoint.report(EndpointEvent.LimitReached(context.peer, Limit.PROXIED_OBSERVATIONS))
            return once()
        }
        val joins = observation.events.replayCache.isNotEmpty()
        val held = observation.latest
        if (held != null && proxy.upstream.now() - held.at >= held.response.options.maxAge.seconds) observation.renew()
        val collector = scope.launch { observation.events.collect { take(resource, it) } }
        resource.follow(ProxiedResource.Subscription(observation, collector))
        resource.first.await()
        val answer = if (joins) once() else resource.current(now())
        resource.isObservable = !resource.hasEnded
        return answer
    }

    /**
     * Which of the [others] ends for a new observation of [destination]: none while there is room, and null when
     * there is none to be had. One goes whose server has said nothing for a day, the longest first: who is left there
     * on either side nobody knows, and without a notification nobody would find out.
     */
    private fun makeRoom(others: Collection<ClientObservation>, destination: Endpoint): List<ClientObservation>? {
        val there = others.filter { it.peer == destination }
        val crowd = when {
            there.size >= config.maxObservationsPerOrigin -> there
            others.size >= config.maxObservations -> others
            else -> return emptyList()
        }
        val now = proxy.upstream.now()
        val silent =
            crowd.mapNotNull { one -> one.latest?.let { one to it.at } }.filter { (_, at) -> now - at >= SILENCE }
        return silent.minByOrNull { (_, at) -> at }?.let { (longest, _) -> listOf(longest) }
    }

    /** Takes note of what came of an observation for [resource]. */
    private fun take(resource: ProxiedResource, event: ClientObservation.Event) {
        when (event) {
            is ClientObservation.Event.Notification -> {
                val response = translated(event.response, resource)
                val isTooLarge = response.payloadSize > MAX_NOTIFICATION
                // It may have come before this client did. The endpoints have a clock each, which started with them.
                val age = proxy.upstream.now() - event.at
                resource.update(response, now() - age, isLast = isTooLarge || !response.isSuccess)
            }
            is ClientObservation.Event.Final -> resource.update(
                translated(event.response, resource), now(), isLast = true,
            )
            is ClientObservation.Event.Failure -> resource.update(
                failed(asException(event.cause), resource), now(), isLast = true,
            )
        }
    }

    private fun asException(cause: Throwable): Exception = cause as? Exception ?: IllegalStateException(cause)

    /** One client less for [observation], which ends with the last one. */
    fun leave(observation: ClientObservation) {
        proxy.upstream.launchGuarded("end a forwarded observation") {
            withContext(NonCancellable) { client.release(observation) }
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
            val target = authorityOf(resource.request.target)
            loops(resource.request.peer, "a 5.08 for a request to $target has this proxy's name")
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
        log.debug { "$code for ${resource.request.peer} from ${resource.label}: $detail" }
        return when (code) {
            CoapCode.GATEWAY_TIMEOUT -> error(code, "No answer from the server")
            CoapCode.BAD_GATEWAY -> error(code, BAD_ANSWER)
            CoapCode.SERVICE_UNAVAILABLE -> busy()
            else -> error(code, null)
        }
    }

    /** An error of the proxy itself, which no cache keeps for the next request (RFC 7252 §5.9.3). */
    private fun error(code: CoapCode, diagnostic: String?) =
        CoapResponse.error(code, diagnostic).withOptions { maxAge(0) }

    private fun busy(): CoapResponse =
        CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE, "The proxy is busy").withOptions {
            maxAge(RETRY_AFTER.inWholeSeconds)
        }

    private fun limited(peer: Endpoint, limit: Limit): CoapResponse {
        server.endpoint.report(EndpointEvent.LimitReached(peer, limit))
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

    private fun authorityOf(target: CoapUri): String = "${target.host}:${target.port}"

    private companion object {
        const val OBSERVE_REGISTER = 0L
        const val OBSERVE_DEREGISTER = 1L
        const val NAME_BYTES = 4
        const val BAD_ANSWER = "No usable answer from the server"

        /** The largest notification the proxy keeps. */
        const val MAX_NOTIFICATION = 65_536

        /** How long an observation without a word may keep its place when another one needs it. */
        val SILENCE = 1.days

        /** When a client may try again that came at a limit. */
        val RETRY_AFTER = 5.seconds

        /** A resolver has its own limit, which is shorter; this is for one that has none. */
        val LOOKUP_TIMEOUT = 30.seconds

        val URI_OPTIONS = listOf(
            CoapOptions.URI_HOST, CoapOptions.URI_PORT, CoapOptions.URI_PATH, CoapOptions.URI_QUERY,
        ).map { it.number }
    }
}
