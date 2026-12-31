package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException

/**
 * An EDHOC handshake over CoAP failed in the transfer, not in EDHOC itself: the server answered a request to
 * its EDHOC resource with something that is neither a 2.04 nor an EDHOC error response (RFC 9528
 * Appendix A.2), such as a 4.04 from a server without one, or the peers could not agree on a cipher suite
 * within a few rounds of RFC 9528 §6.3.
 *
 * [isTransient] tells an answer that may be another one later from one that will not.
 *
 * It is an [EdhocException], so one `catch` covers every way [EdhocClientHandshake] fails for the peer's
 * part. As for [dev.kcoap.edhoc.EdhocPeerErrorException], there is nothing to answer: [errorMessage] is null.
 *
 * @property response the response that was not EDHOC, or null when the failure was not about one response.
 */
public class EdhocTransferException(message: String, public val response: CoapResponse? = null) :
    EdhocException(EdhocError.unspecified(message), message) {
    override val errorMessage: ByteArray? get() = null

    /**
     * Whether [response] says that the server, or a proxy on the way to it, could not do it now: 4.29 and the 5.xx for
     * that, and a 4.08, with which a server that restarted answers the next block of a long message.
     */
    override val isTransient: Boolean get() = response?.code in TRANSIENT

    private companion object {
        val TRANSIENT = setOf(
            CoapCode.REQUEST_ENTITY_INCOMPLETE, CoapCode.TOO_MANY_REQUESTS, CoapCode.INTERNAL_SERVER_ERROR,
            CoapCode.BAD_GATEWAY, CoapCode.SERVICE_UNAVAILABLE, CoapCode.GATEWAY_TIMEOUT,
        )
    }
}
