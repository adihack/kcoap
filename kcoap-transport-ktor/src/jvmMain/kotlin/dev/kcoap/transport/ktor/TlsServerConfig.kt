package dev.kcoap.transport.ktor

import dev.kcoap.transport.CoapScheme
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * How a [KtorTlsListener] runs TLS for `coaps+tcp` (RFC 8323 §8.2, §9.1).
 *
 * @property identity the server's certificate, which must name the host in the URIs clients use (RFC 9525 §6), and its
 *   private key.
 * @property clientCertificates whether clients are asked for a certificate; [TlsClientCertificates.NotRequested] by
 *   default.
 * @property allowsAnyPortWithoutAlpn whether to serve clients that do not offer the ALPN protocol `coap`
 *   ([CoapScheme.ALPN]) on ports other than 5684. RFC 8323 §8.2 has them offer it there, so by default they are refused;
 *   on 5684 it is up to the client. Set this when clients reach the listener at 5684 but it is bound to another port, as
 *   behind a port mapping.
 * @property maxPendingHandshakes how many handshakes run at a time. More clients wait to be accepted, in the queue of
 *   the operating system. A client that stalls takes one of the places for [handshakeTimeout].
 * @property handshakeTimeout how long a client has for its handshake.
 */
public class TlsServerConfig(
    public val identity: TlsIdentity,
    public val clientCertificates: TlsClientCertificates = TlsClientCertificates.NotRequested,
    public val allowsAnyPortWithoutAlpn: Boolean = false,
    public val maxPendingHandshakes: Int = 128,
    public val handshakeTimeout: Duration = 10.seconds,
) {
    init {
        require(maxPendingHandshakes > 0) { "At least one handshake must be able to run, not $maxPendingHandshakes" }
        require(handshakeTimeout.isPositive()) { "The handshake timeout must be positive, not $handshakeTimeout" }
    }

    override fun toString(): String =
        "TlsServerConfig(clientCertificates=$clientCertificates, allowsAnyPortWithoutAlpn=$allowsAnyPortWithoutAlpn, " +
            "maxPendingHandshakes=$maxPendingHandshakes, handshakeTimeout=$handshakeTimeout)"
}
