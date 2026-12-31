package dev.kcoap.coap.security

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.authority
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral

/**
 * The origin server of this request, which goes to [proxy]: its scheme, host and port, without path and query. Null for
 * a request without Proxy-Uri and Proxy-Scheme (RFC 7252 §5.10.2), whose server is the peer itself.
 *
 * For message security that has a context for each server: behind a proxy they all have the proxy's [Endpoint], which is
 * what [ClientMessageSecurity] gets as the peer, and the context is the one of the server. A missing Uri-Host or Uri-Port
 * means that of [proxy] (§6.5), so this is the server that the proxy will send the request to. The host is in lower case,
 * and an IP address in its canonical form, so equal servers give equal URIs.
 *
 * @throws IllegalArgumentException when the options name no server, such as a Proxy-Uri with another scheme than CoAP's.
 *   For the application's own requests; a proxy cannot read those of a peer with it. Do not take it for null, or the
 *   request would be protected for the proxy.
 */
public fun CoapMessage.proxiedOrigin(proxy: Endpoint): CoapUri? {
    options.proxyUri?.let { return CoapUri.parse(it).origin() }
    val name = options.proxyScheme ?: return null
    val scheme = requireNotNull(CoapScheme.fromScheme(name)) { "Not a CoAP scheme: $name" }
    val authority = OptionSet.build {
        options.uriHost?.let { uriHost(it) }
        options.uriPort?.let { uriPort(it) }
    }
    val (host, port) = proxy.authority() ?: ("" to 0)
    return CoapUri.fromOptions(scheme, host, port, authority).origin()
}

private fun CoapUri.origin(): CoapUri = CoapUri(scheme, IpLiteral.canonical(host) ?: host.lowercase(), port)
