package dev.kcoap.coap.client

import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.failureOf
import dev.kcoap.common.InternalKcoapApi
import dev.kcoap.transport.Endpoint

/**
 * The peer that requests for [uri] go to: its server, or [CoapClientConfig.proxy] when one is set. This client's
 * [CoapClientConfig.resolver] finds it, with the resolver's failures translated as
 * the [EndpointResolver] contract says: a [CoapException], such as [CoapException.Reason.UNRESOLVED_HOST], passes
 * unchanged, and any other exception is [CoapException.Reason.UNRESOLVED_HOST] with it as cause. That includes a
 * cancellation of the resolver's own, such as its `withTimeout` expiring, while the caller is still active; the
 * caller's cancellation passes unchanged.
 *
 * The client's requests resolve through it, and so does kcoap-edhoc-oscore's `PeerSecurity.install`, which finds
 * the endpoint those requests go to, so that a platform's DNS failure reaches either as the same [CoapException]
 * rather than as an exception that no `@Throws` lists. The host and port are those of [uri] (RFC 7252 §6.4).
 */
@InternalKcoapApi
public suspend fun CoapClient.resolvePeer(uri: CoapUri): Endpoint {
    val next = config.proxy ?: uri
    return try {
        config.resolver.resolve(next)
    } catch (e: CoapException) {
        throw e
    } catch (thrown: Throwable) {
        val e = failureOf(thrown)
        throw CoapException("Cannot resolve ${next.host}: ${e.message}", CoapException.Reason.UNRESOLVED_HOST, e)
    }
}
