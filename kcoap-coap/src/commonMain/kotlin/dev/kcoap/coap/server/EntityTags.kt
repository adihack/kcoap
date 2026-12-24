package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse

/** Validates the representations clients name by their ETags (RFC 7252 §5.10.6.2). */
internal class EntityTags {
    /**
     * [response] to [request], or 2.03 Valid in its place when the client named its ETag, so it already has the
     * representation (RFC 7252 §5.9.1.3, §5.10.6.2): for a GET or FETCH (RFC 8132 §2.3.2) that is answered 2.05. The 2.03 has
     * the options of the 2.05, Max-Age among them, except those that describe the body it leaves out.
     *
     * A request for a later block wants that block, whatever ETag it names. A handler's own 2.03 and every other code pass
     * unchanged, and so does a response with several ETags, which §5.10.6.1 does not allow.
     */
    fun validated(request: CoapMessage, response: CoapResponse): CoapResponse {
        if (response.code != CoapCode.CONTENT || request.code != CoapCode.GET && request.code != CoapCode.FETCH) return response
        val named = request.options.etags
        if (named.isEmpty() || (request.options.block2?.number ?: 0) > 0) return response
        val current = response.options.etags.singleOrNull() ?: return response
        if (named.none { it.contentEquals(current) }) return response
        val options = response.options.toBuilder().remove(CoapOptions.CONTENT_FORMAT.number).remove(CoapOptions.SIZE2.number).build()
        return CoapResponse(CoapCode.VALID, options)
    }
}
