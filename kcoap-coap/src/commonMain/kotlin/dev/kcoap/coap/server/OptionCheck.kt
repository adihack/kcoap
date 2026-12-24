package dev.kcoap.coap.server

import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.stack.unrecognizedCritical

/** The critical options a server recognizes in a request; [unrecognizedCritical] finds the others (RFC 7252 §5.4.1). */
internal object OptionCheck {
    /**
     * The critical options the server itself processes: the URI options, Accept (4.06 when it cannot be
     * met), the Block options and the proxy options (answered with 5.05). Elective options never cause
     * 4.02 and are not listed.
     */
    val SERVER_RECOGNIZED: Set<Int> = setOf(
        CoapOptions.URI_HOST, CoapOptions.URI_PORT, CoapOptions.URI_PATH, CoapOptions.URI_QUERY, CoapOptions.ACCEPT,
        CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.PROXY_URI, CoapOptions.PROXY_SCHEME,
    ).map { it.number }.toSet()

    /**
     * Q-Block1 and Q-Block2, recognized together or not at all (RFC 9177 §4.1), for the requests a server with
     * Q-Block on takes them in ([QBlockServerConfig]); for every other request they stay unrecognized.
     */
    val Q_BLOCK_RECOGNIZED: Set<Int> = setOf(CoapOptions.Q_BLOCK1.number, CoapOptions.Q_BLOCK2.number)
}
