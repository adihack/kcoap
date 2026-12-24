package dev.kcoap.transport.ktor

import dev.kcoap.transport.CoapScheme
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * How a [KtorTlsConnector] runs TLS for `coaps+tcp` (RFC 8323 §8.2, §9.1).
 *
 * @property trust which certificate authorities vouch for a server; [TlsTrust.Platform] by default.
 * @property pinner an extra check of the validated chain, or null for none.
 * @property allowsAnyPortWithoutAlpn whether to stay connected to a server that does not select the ALPN protocol `coap`
 *   ([CoapScheme.ALPN]) on a port other than 5684. The connector offers it on every port. RFC 8323 §8.2 has a client
 *   close such a connection, except on 5684, where a server that negotiates no ALPN implies `coaps+tcp`; so that is the
 *   default. Set this for a server known to speak CoAP there without ALPN. On Android before API level 29, whose TLS
 *   has no ALPN, no other port than 5684 can be reached unless this is set.
 * @property identity the certificate for servers that ask for one, with its private key, or null for none. With TLS 1.3
 *   a server judges it after the client's handshake is over: when it refuses, or requires one and there is none, the
 *   connection opens and the first read fails with the server's alert.
 * @property handshakeTimeout how long the handshake may take, once the TCP connection is open.
 */
public class TlsClientConfig(
    public val trust: TlsTrust = TlsTrust.Platform,
    public val pinner: CertificatePinner? = null,
    public val allowsAnyPortWithoutAlpn: Boolean = false,
    public val identity: TlsIdentity? = null,
    public val handshakeTimeout: Duration = 10.seconds,
) {
    init {
        require(handshakeTimeout.isPositive()) { "The handshake timeout must be positive, not $handshakeTimeout" }
    }

    /** The constructor of 0.1.0. */
    @Deprecated("Kept for binaries compiled against kcoap 0.1.0", level = DeprecationLevel.HIDDEN)
    public constructor(trust: TlsTrust = TlsTrust.Platform, pinner: CertificatePinner? = null, allowsAnyPortWithoutAlpn: Boolean = false) :
        this(trust, pinner, allowsAnyPortWithoutAlpn, identity = null)

    override fun toString(): String =
        "TlsClientConfig(trust=$trust, pinner=${if (pinner == null) "none" else "set"}, " +
            "allowsAnyPortWithoutAlpn=$allowsAnyPortWithoutAlpn, identity=${if (identity == null) "none" else "set"}, " +
            "handshakeTimeout=$handshakeTimeout)"

    public companion object {
        /** The platform trust store, no pinning, no client certificate, and ALPN wherever RFC 8323 wants it. */
        public val Default: TlsClientConfig = TlsClientConfig()
    }
}
