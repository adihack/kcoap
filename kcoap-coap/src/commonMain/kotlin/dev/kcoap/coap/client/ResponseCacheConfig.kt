package dev.kcoap.coap.client

import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.security.CacheScope

/**
 * Lets a [CoapClient] keep 2.05 responses to GET and FETCH and answer equal requests from them (RFC 7252 §5.6): without
 * asking the server while they are fresh (Max-Age, 60 seconds where the server gives none), and after a short 2.03 Valid
 * when they have an ETag. The cache is in memory and private to one client.
 *
 * A response from the cache may be as old as its Max-Age. [CoapRequest.Builder.bypassesCache] asks the server for one
 * request, and [CoapClient.clearCache] forgets everything. A request of the client's own that may change a resource, such as
 * a PUT, and a notification of an observation make what is kept of that path go or be validated; a change nobody told
 * this client of does not. Under message security, responses are kept apart by security context ([CacheScope]).
 *
 * @property maxEntries the most responses kept; the one used longest ago goes first.
 * @property maxBytes about how much memory they take: bodies, options and bookkeeping. A larger response is not kept.
 */
public class ResponseCacheConfig(
    public val maxEntries: Int = 256,
    public val maxBytes: Int = 4 * 1024 * 1024,
) {
    init {
        require(maxEntries > 0) { "The number of cached responses must be positive: $maxEntries" }
        require(maxBytes > 0) { "The size of the cache must be positive: $maxBytes" }
    }

    override fun toString(): String = "ResponseCacheConfig(maxEntries=$maxEntries, maxBytes=$maxBytes)"
}
