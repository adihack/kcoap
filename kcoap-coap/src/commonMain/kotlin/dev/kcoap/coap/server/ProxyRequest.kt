package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapUri
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity

/**
 * What a [ProxyPolicy] decides on: a request that a client asks a [ForwardProxy] to forward.
 *
 * @property method the request method. With OSCORE it says only POST or FETCH (RFC 8613 §4.2).
 * @property target where the request is to go. With OSCORE it has the host and the port only, since the path and the
 *   query are encrypted (RFC 8613 §4.1.3.3). The host is in lower case, and an IP address in its canonical form. A name
 *   may have any characters in it, line breaks too: `target.toString()` encodes them for a log.
 * @property peer the client, where the request came from. Over UDP without DTLS anybody can write any address there.
 * @property peerIdentity what channel security (DTLS, or TLS on a connection) authenticated about the client.
 * @property hasOscore whether the request has an OSCORE option (RFC 8613 §2). The proxy cannot check it, so it proves
 *   nothing about the client.
 */
public class ProxyRequest(
    public val method: CoapCode,
    public val target: CoapUri,
    public val peer: Endpoint,
    public val peerIdentity: PeerIdentity,
    public val hasOscore: Boolean,
) {
    override fun toString(): String =
        "ProxyRequest($method ${target.authorityText} from $peer, oscore=$hasOscore)"
}
