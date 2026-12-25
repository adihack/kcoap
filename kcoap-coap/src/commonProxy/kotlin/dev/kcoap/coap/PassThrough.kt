package dev.kcoap.coap

import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.transport.Endpoint

/**
 * The client half of a proxy that knows nothing of message security: requests go out as they are, and in a response the
 * OSCORE option, critical and unknown to such a client, becomes the elective [CARRIED], so that it arrives.
 */
internal object PassThrough : ClientMessageSecurity {
    /** A number for experiments (RFC 7252 §12.2). */
    const val CARRIED = 65_000

    override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

    override suspend fun protectRequest(
        request: CoapMessage,
        peer: Endpoint,
        maxMessageSize: Int,
    ): ProtectedRequest = object : ProtectedRequest {
        override val message: CoapMessage = request

        override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
            val oscore = response.options.oscore ?: return ResponseVerification.Verified(response)
            val carried = response.toBuilder().options {
                remove(CoapOptions.OSCORE.number)
                add(CoapOption(CARRIED, oscore))
            }.build()
            return ResponseVerification.Verified(carried)
        }

        override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int) = null

        override suspend fun onExchangeEnded() {}
    }
}
