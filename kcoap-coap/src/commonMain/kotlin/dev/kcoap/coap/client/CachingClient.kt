package dev.kcoap.coap.client

import dev.kcoap.coap.BodySource
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.log.LogTags
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/**
 * What a client with a response cache does with its requests (RFC 7252 §5.6): it answers a GET or FETCH from [store] while it
 * can, has a response that is no longer fresh validated by its ETag, and has every other request, which may change
 * something, make what is stored of its resource doubtful.
 *
 * It sits above block-wise transfer and message security, so it stores whole bodies and only what message security
 * verified, with the Max-Age the server gave end to end (RFC 8613 §4.1.3.1). Requests under way are not shared: two equal
 * ones at the same time both go to the server.
 */
internal class CachingClient(private val client: CoapClient, config: ResponseCacheConfig) {
    val store = ResponseStore(config) { client.endpoint.now() }
    private val log = client.endpoint.config.loggerFactory.logger(LogTags.COAP_CLIENT)

    /** The options that keep a request away from the store ([goesAround]). */
    private val goesAround = if (client.config.proxy == null) GOES_AROUND + CoapOptions.PROXY_SCHEME.number else GOES_AROUND

    /**
     * The response to [message], with [body] in place of its payload if not null, from the store unless [bypasses], or from
     * the server, as [CoapClient.send] gets it.
     */
    suspend fun send(
        peer: Endpoint,
        message: CoapMessage,
        confirmable: Boolean,
        bypasses: Boolean,
        mayUseQBlock: Boolean,
        body: BodySource? = null,
    ): CoapResponse {
        if (!isRead(message)) {
            return write(peer, message) { witnessed(peer, message, confirmable, mayUseQBlock, body).first }
        }
        // What a body in a source asks for cannot be part of a key.
        val scope = if (body != null || goesAround(message)) null else client.scopeNow(peer, message)
        if (scope == null) {
            log.debug { "Cache for $peer: not used" }
            return witnessed(peer, message, confirmable, mayUseQBlock, body).first
        }
        val key = OperationKey.of(peer, scope, message).withoutETags()
        // An application that names an ETag has a representation of its own, and wants to hear about that one.
        var mayServe = !bypasses && CoapOptions.ETAG.number !in message.options
        while (true) {
            val fill = when (val found = store.begin(key, mayServe)) {
                is ResponseStore.Lookup.Hit -> {
                    log.debug { "Cache for $peer: hit, ${found.response.payloadSize} bytes" }
                    return found.response
                }
                is ResponseStore.Lookup.Miss -> found.fill
            }
            try {
                val etag = fill.validating?.etag
                log.debug { "Cache for $peer: ${if (etag == null) "miss" else "validating"}" }
                val asked = if (etag == null) message else message.toBuilder().options { etag(etag) }.build()
                val (response, seen) = witnessed(peer, asked, confirmable, mayUseQBlock)
                store.complete(fill, response, isTrusted = seen === scope)?.let { return it }
            } finally {
                withContext(NonCancellable) { store.end(fill) }
            }
            // Without an ETag of the store's in the request, the next response is the caller's whatever it is.
            mayServe = false
        }
    }

    /** Sends [message], which wants no response ([wantsNoResponse]) and so gets none from the store. */
    suspend fun sendSilently(peer: Endpoint, message: CoapMessage, confirmable: Boolean): CoapResponse? {
        val send = suspend { client.sendSilently(peer, message, confirmable) }
        return if (isRead(message)) send() else write(peer, message, send)
    }

    private fun isRead(message: CoapMessage): Boolean = message.code == CoapCode.GET || message.code == CoapCode.FETCH

    /**
     * A notification of the observation [registration] came: what is stored of its resource is no longer known to be the
     * current state (RFC 7641 §3.3.1).
     */
    suspend fun notified(peer: Endpoint, registration: CoapMessage) =
        store.invalidate(peer, registration.options.uriHost, registration.options.uriPath)

    /**
     * Has [send] send [message], whose method may change the resource, and makes what is stored of that and of the
     * Location in the answer doubtful (RFC 7252 §5.9.1.1, §5.9.1.2, §5.9.1.4, §5.10.7; RFC 8132 §3). Before it goes
     * out, since it may act long before its answer comes, and again when it is over, however it ended, since a GET in
     * between may have got the old state.
     */
    private suspend fun <R : CoapResponse?> write(peer: Endpoint, message: CoapMessage, send: suspend () -> R): R {
        val host = message.options.uriHost
        val path = message.options.uriPath
        store.invalidate(peer, host, path)
        var created: List<String>? = null
        try {
            val response = send()
            // Location-Query alone means the root (§5.10.7).
            if (response != null && LOCATION.any { it in response.options }) created = response.options.locationPath
            return response
        } finally {
            withContext(NonCancellable) {
                store.invalidate(peer, host, path)
                created?.let { store.invalidate(peer, host, it) }
            }
        }
    }

    /**
     * Whether a GET or FETCH neither takes from the store nor adds to it: one that asks for a part of a body or for an
     * observation, depends on a condition, has a Proxy-* option of the application's, whose target the client does not
     * see, or has a body that GET gives no meaning. The one of [CoapClientConfig.proxy] is part of the key instead. By
     * number, since the options are not checked here and a getter may throw for a bad length.
     */
    private fun goesAround(message: CoapMessage): Boolean =
        message.code == CoapCode.GET && message.payloadSize > 0 ||
            message.options.any { it.number in goesAround }

    /**
     * The response of the server, and the one scope all exchanges for it had, or null. Every call has a witness of its own,
     * writes too: message security may send requests through this client while it protects one, as EDHOC does with message_3,
     * and those are not exchanges of the outer call.
     */
    private suspend fun witnessed(
        peer: Endpoint,
        message: CoapMessage,
        confirmable: Boolean,
        mayUseQBlock: Boolean,
        body: BodySource? = null,
    ): Pair<CoapResponse, CacheScope?> {
        val witness = ScopeWitness()
        val response = withContext(witness) { client.send(peer, message, confirmable, mayUseQBlock, body) }
        return response to witness.scope
    }

    private companion object {
        val GOES_AROUND = setOf(
            CoapOptions.IF_MATCH, CoapOptions.IF_NONE_MATCH, CoapOptions.PROXY_URI, CoapOptions.OBSERVE,
            CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.Q_BLOCK1, CoapOptions.Q_BLOCK2,
        ).map { it.number }.toSet()
        val LOCATION = listOf(CoapOptions.LOCATION_PATH.number, CoapOptions.LOCATION_QUERY.number)
    }
}
