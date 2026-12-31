package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.resolvePeer
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.proxiedOrigin
import dev.kcoap.common.KcoapException
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.transport.Endpoint
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Client-side message security chosen per server: a [CoapClient] is created with one `PeerSecurity`, and a
 * protection is installed for a server once a handshake with it completes. Requests to the EDHOC resource
 * ([unprotectedPaths]) go out unprotected.
 *
 * ```
 * val peers = PeerSecurity()
 * val client = CoapClient(transport, scope, CoapClientConfig { security = peers })
 * val server = CoapUri.parse("coap://192.0.2.1")
 * val (_, protection) = EdhocClientHandshake.over(client, server, config, crypto).runCombined()
 * peers.install(client, server, protection)
 * client.get("coap://192.0.2.1/lights")
 * ```
 *
 * Protections are kept per transport [Endpoint], the peer the client's requests go to. [install] with a [CoapUri] finds
 * that endpoint with the client's own resolver, as the client does for its requests.
 *
 * **Behind a proxy** ([dev.kcoap.coap.client.CoapClientConfig.proxy]) that peer is the proxy for every server, so there
 * they are kept per server as well, by what each request says of it ([proxiedOrigin]). Use the functions that take the
 * client and a [CoapUri]; the ones with an [Endpoint] are for requests that go to no proxy. A request for a server without
 * a protection never gets the one of another, nor one installed for the proxy itself. A request whose application wrote
 * the options for the proxy is one like that: without `CoapClientConfig.proxy`, [install] cannot know of the server
 * behind, and takes the protection for the proxy's own. Such a request fails, with [allowUnprotected] too.
 *
 * A request to a server without a protection fails with [MessageSecurityException] before anything is sent,
 * which the client reports as `CoapException.Reason.SECURITY` with it as cause, also after [remove], so a
 * missing [install] never sends plaintext silently (ADR 0008). A client that talks to
 * some servers without message security sets [allowUnprotected]. That includes discovery before the handshake:
 * `client.discover(server)` asks `/.well-known/core`, which is not in [unprotectedPaths] by default, so finding the
 * EDHOC resource (`rt=core.edhoc`) takes a plain client, or `/.well-known/core` added to [unprotectedPaths]; so does
 * an EDHOC resource at another path than the default. A client with Q-Block in `QBlockMode.PROBE` under message
 * security needs nothing of the kind: its probe, refused until [install], leaves the request to the rules here.
 *
 * **One context per server.** After a new handshake, [install] replaces the protection of the server, and the context of
 * the old one leaves [contexts], so its C_I is free for a later session. Requests that are under way under the old
 * context still take their responses, and an observation made with it goes on until the server drops the context; make
 * it again under the new one.
 *
 * Thread safe: [install] and [remove] may run while requests are sent. A request takes the protection that is there
 * when it is protected, and keeps it for its response.
 *
 * A server with a pre-shared key instead of EDHOC has its place here too: [install] an [OscoreClient] with the context, or
 * with the `ClientRederivation`, of that server. An application without EDHOC needs only kcoap-oscore, whose
 * `OscoreClient(ClientContextResolver)` chooses the context for each request.
 *
 * @param unprotectedPaths Uri-Paths always sent unprotected, by default the EDHOC resource.
 * @param allowUnprotected whether requests to a server without a protection go out unprotected; false by
 *   default, which fails them. Not those through a proxy that has a protection itself, which fail all the same.
 *   **Take care with host names:** a protection covers one address, and a client whose resolver looks names up, such
 *   as kcoap-transport-ktor's `DnsEndpointResolver`, sends a request to whatever address the name has then. When that
 *   changes, this setting lets requests to the same URI go out in plaintext, without an error, until a handshake with
 *   the new address; with the default they fail.
 * @property contexts the contexts of the protections installed and of the handshakes that [EdhocClientHandshake.over]
 *   makes with this client, whose C_I differ (RFC 9668 §4.1.1).
 */
public class PeerSecurity(
    private val unprotectedPaths: Set<String> = setOf("/${EdhocOverCoap.WELL_KNOWN_PATH}"),
    private val allowUnprotected: Boolean = false,
    public val contexts: ClientContexts = ClientContexts(),
) : ClientMessageSecurity {
    private val lock = Mutex()

    /**
     * Held by [install] and [remove] until [contexts] agrees with the protections again: a context that one of them takes
     * out may be the one another is installing. Requests do not wait for it.
     */
    private val changes = Mutex()
    private val protections = mutableMapOf<Server, ClientMessageSecurity>()

    /** A server as its requests show it: the [peer] they go to and, where that is a proxy, whom they are for behind it. */
    private data class Server(val peer: Endpoint, val origin: CoapUri?) {
        override fun toString(): String = if (origin == null) "$peer" else "$origin behind $peer"
    }

    /**
     * Protects every request to [peer] itself with [security] from now on, replacing what was installed for it.
     *
     * A call or an observation under way ends in the context it began in: the server takes the rest of a body from no
     * other. If it does not have that context any more, as with [OneContextPerCredential], a call that takes several
     * requests begins again in the new one, once. It fails with `CoapException.Reason.UNVERIFIED_RESPONSE` where that
     * could take effect twice, as for a POST whose last block was sent, and with Q-Block.
     *
     * The context of [security] joins [contexts] if it is not there, such as one the application provisioned, and that
     * of the protection it replaces leaves them, unless another peer's protection has it too. Both when it is an
     * [OscoreClient] with one context or a [CombinedRequestSecurity]; the context inside any other
     * [ClientMessageSecurity] is the application's to add and remove.
     *
     * When the repository of [contexts] refuses the new context, as [ExpiringContexts] does once the credential of the
     * peer has expired, or fails to take it, its exception passes and what was installed for [peer] stays. When it fails
     * only after that, as it takes the old context out or, after a key update, the new one in its place, its exception
     * passes too, but [security] is installed.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun install(peer: Endpoint, security: ClientMessageSecurity): Unit =
        install(Server(peer, origin = null), security)

    private suspend fun install(server: Server, security: ClientMessageSecurity) {
        changes.withLock {
            val context = contextOf(security)
            // First, so that nothing has changed when it fails.
            val isAdded = context == null || contexts.repository.addIfAbsent(context)
            retireUnused(lock.withLock { protections.put(server, security) })
            // The old one was in its way when the keys were updated: both have the same Recipient ID (RFC 9528
            // Appendix H).
            if (!isAdded) contexts.repository.addIfAbsent(context)
        }
    }

    /**
     * Protects every request that [client] sends to the server of [server] with [security] from now on: the
     * endpoint of [server]'s scheme, host and port, which the client's own resolver
     * ([dev.kcoap.coap.client.CoapClientConfig.resolver]) finds, as for the client's requests. A resolver that
     * maps one name to different addresses over time needs [install] again for each. Behind the client's proxy it is this
     * server alone, by the host as [server] names it: a protection for a name does not cover the address of the name.
     *
     * The resolver's failures reach the caller as they reach the client's requests
     * ([dev.kcoap.coap.client.EndpointResolver]): a host that cannot be resolved, whatever the resolver threw for
     * it, a platform's DNS exception or the cancellation of its own `withTimeout` included, is a `CoapException`
     * with `UNRESOLVED_HOST` and that failure as cause, which Swift catches as an `NSError`. Nothing is installed
     * then.
     *
     * @return the endpoint the requests go to, which is the proxy's for a client that has one. Then it does not stand
     * for
     *   this protection: take [remove] and [isProtected] with [client] and [server], which are right in either case.
     * @throws dev.kcoap.coap.stack.CoapException with `UNRESOLVED_HOST` when the host of [server] cannot be resolved.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun install(client: CoapClient, server: CoapUri, security: ClientMessageSecurity): Endpoint {
        val found = find(client, server)
        install(found, security)
        return found.peer
    }

    /** How the requests of [client] for [server] look to [protectionFor]. */
    private suspend fun find(client: CoapClient, server: CoapUri): Server {
        val peer = client.resolvePeer(server)
        if (client.config.proxy == null) return Server(peer, origin = null)
        val named = CoapMessage.request(CoapCode.GET) {
            options {
                proxyScheme(server.scheme.scheme)
                addAll(server.toOptions(destinationHost = "", destinationPort = 0))
            }
        }
        return Server(peer, named.proxiedOrigin(peer))
    }

    /**
     * Removes the protection for [peer], and its context from [contexts] as [install] does: requests to it fail again,
     * unless [allowUnprotected]. Also with that, a call or an observation that began under the protection sends nothing
     * without it: it fails with `CoapException.Reason.SECURITY` when it needs a further block.
     *
     * What is installed for a server behind [peer], a proxy, stays: that goes with the client and the server's URI.
     */
    public suspend fun remove(peer: Endpoint): Unit = remove(Server(peer, origin = null))

    /**
     * Removes the protection that [install] put in place for the requests of [client] to [server], as [remove] with an
     * endpoint does.
     *
     * @throws dev.kcoap.coap.stack.CoapException with `UNRESOLVED_HOST` when the host cannot be resolved.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun remove(client: CoapClient, server: CoapUri): Unit = remove(find(client, server))

    private suspend fun remove(server: Server) {
        changes.withLock { retireUnused(lock.withLock { protections.remove(server) }) }
    }

    /** Takes the context of [old] out of [contexts] when no protection has it any more; under [changes]. */
    private suspend fun retireUnused(old: ClientMessageSecurity?) {
        val context = old?.let(::contextOf) ?: return
        val isUsed = lock.withLock { protections.values.any { contextOf(it) === context } }
        if (!isUsed) contexts.repository.remove(context)
    }

    private fun contextOf(security: ClientMessageSecurity): SecurityContext? = when (security) {
        is OscoreClient -> security.onlyContext
        is CombinedRequestSecurity -> contextOf(security.oscore)
        else -> null
    }

    /**
     * Whether a protection is installed for the requests that go to [peer] and no further. It says nothing of the
     * servers behind [peer], when that is a proxy: ask for those with the client and the server's URI.
     */
    public suspend fun isProtected(peer: Endpoint): Boolean = isProtected(Server(peer, origin = null))

    /**
     * Whether a protection is installed for the requests of [client] to [server].
     *
     * @throws dev.kcoap.coap.stack.CoapException with `UNRESOLVED_HOST` when the host cannot be resolved.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun isProtected(client: CoapClient, server: CoapUri): Boolean = isProtected(find(client, server))

    private suspend fun isProtected(server: Server): Boolean = lock.withLock { server in protections }

    /**
     * The installed protection's answer for [peer]; null for [unprotectedPaths], and for a server without a
     * protection when [allowUnprotected] is set.
     *
     * @throws MessageSecurityException when [peer] has no protection and [allowUnprotected] is not set, or when it
     * has one
     *   but the request goes on from there to a server without.
     */
    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest? =
        protectionFor(request, peer)?.protectRequest(request, peer, maxMessageSize)

    /**
     * Has the installed protection get [peer] ready for the body of [request]; true for [unprotectedPaths], and for a
     * server without a protection when [allowUnprotected] is set. A protection installed once the body is under way is not
     * asked any more: the rest of the body goes out in the context it began in ([install]).
     *
     * @throws MessageSecurityException when [peer] has no protection and [allowUnprotected] is not set, or when it
     * has one
     *   but the request goes on from there to a server without.
     */
    override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean): Boolean =
        protectionFor(request, peer)?.prepareBody(request, peer, mayWait) ?: true

    /**
     * The scope the installed protection gives for [request], or [CacheScope.Unprotected] when it goes out unprotected
     * on purpose. The context of every session has a scope of its own, so once the protection of a new session is
     * installed, a client with a response cache serves nothing that came under the old one.
     *
     * @throws MessageSecurityException when [peer] has no protection and [allowUnprotected] is not set, or when it
     * has one
     *   but the request goes on from there to a server without.
     */
    override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? {
        val security = protectionFor(request, peer) ?: return CacheScope.Unprotected
        return security.cacheScope(request, peer)
    }

    /** The protection [request] goes through, or null when it goes unprotected on purpose. */
    private suspend fun protectionFor(request: CoapMessage, peer: Endpoint): ClientMessageSecurity? {
        if (request.options.path in unprotectedPaths) return null
        val origin = try {
            request.proxiedOrigin(peer)
        } catch (e: IllegalArgumentException) {
            throw MessageSecurityException("The request does not say which server behind $peer it is for", cause = e)
        }
        val server = Server(peer, origin)
        val (security, isOnlyForPeer) = lock.withLock {
            val found = protections[server]
            found to (found == null && origin != null && Server(peer, origin = null) in protections)
        }
        if (isOnlyForPeer) {
            // Whoever installed it meant to have these requests protected, so they never go out in plaintext.
            throw MessageSecurityException(
                "No message security installed for $server, only for the proxy itself: " +
                    "set CoapClientConfig.proxy and install it with the URI of the server",
            )
        }
        if (security == null && !allowUnprotected) throw MessageSecurityException("No message security installed for $server")
        return security
    }
}
