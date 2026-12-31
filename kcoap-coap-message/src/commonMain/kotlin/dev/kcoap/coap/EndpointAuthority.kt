package dev.kcoap.coap

import dev.kcoap.common.InternalKcoapApi
import dev.kcoap.transport.Endpoint

/**
 * The host and port that a missing Uri-Host and Uri-Port stand for in a request to this endpoint (RFC 7252 §5.10.1,
 * RFC 8323 §8.5, §8.6). For a WebSocket those of its own URI, whose default ports are the ones of `coap+ws` and `coaps+ws`
 * (§8.3, §8.4), since the server knows them from the Host field and its own port. Null for an endpoint whose address is
 * no host of a URI, and for a WebSocket whose URI has no host, which no connector opens.
 */
@InternalKcoapApi
public fun Endpoint.authority(): Pair<String, Int>? = when (this) {
    is Endpoint.Udp -> host to port
    is Endpoint.Tcp -> host to port
    is Endpoint.WebSocket -> {
        val authority = uri.substringAfter("://", "").substringBefore('/').substringBefore('?').substringAfterLast('@')
        CoapUri.parseOrNull("${scheme.scheme}://$authority")?.let { it.host to it.port }
    }
    is Endpoint.Secure, is Endpoint.Opaque -> null
}
