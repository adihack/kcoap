package dev.kcoap.transport.ktor

import dev.kcoap.coap.stack.CoapException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import io.ktor.network.selector.SelectorManager
import java.io.IOException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext

/**
 * Opens TLS connections for `coaps+tcp` (RFC 8323 §8.2, §9.1) on the JVM and Android, with the platform's own TLS (JSSE)
 * over ktor-network's sockets. The server is authenticated by certificate (the Certificate mode of RFC 8323 §9.1): its
 * chain must be valid under [TlsClientConfig.trust], the platform trust store by default, and name the host of the URI
 * (RFC 9525 §6), and then pass [TlsClientConfig.pinner] if one is set; otherwise the handshake fails and nothing is
 * sent. The connection reports that chain as its [Connection.peerIdentity], a [PeerIdentity.Certificate].
 *
 * ```
 * val client = CoapClient(listOf(KtorTcpConnector(), KtorTlsConnector()), scope)
 * client.get("coaps+tcp://coap.example.org/sensors/temp")
 * ```
 *
 * - TLS 1.3 and 1.2, with the cipher suites RFC 9325 §4.2 recommends; RFC 7925's CCM_8 suites are not in JSSE.
 * - The ALPN protocol `coap` is offered on every port, and required on every port but 5684, as RFC 8323 §8.2 has it
 *   ([TlsClientConfig.allowsAnyPortWithoutAlpn]).
 * - A client certificate for servers that want one ([TlsClientConfig.identity]). No PreSharedKey or RawPublicKey mode.
 * - Server Name Indication carries the host when it is a name, never an IP literal (RFC 6066 §3).
 * - Every connection has a full handshake, so the server's certificate is checked each time; no session is resumed. A
 *   renegotiation ends the connection.
 * - A connection that ends without the server's close_notify fails, rather than end: someone may have cut it off.
 *
 * It exists on the JVM and Android only: kcoap has no TLS on Linux native and Apple platforms (docs/platforms.md).
 *
 * @property config the trust, the pinning hook, the client's own certificate and the ALPN exception.
 * @param selector the ktor selector to use, which must stay open as long as the connections; when null, the connector
 *   creates one, on a thread of its own, and closes it when it and its connections are closed.
 */
public class KtorTlsConnector(
    public val config: TlsClientConfig = TlsClientConfig.Default,
    selector: SelectorManager? = null,
    loggerFactory: LoggerFactory = LoggerFactory.Global,
) : Connector {
    private val log = loggerFactory.logger(LogTags.TRANSPORT)
    private val own = if (selector == null) SharedSelector() else null
    private val selector: SelectorManager = selector ?: own!!.manager
    private var lookup = HostLookup()
    private var alpn = Alpn.Platform

    /** For tests, which look names up themselves or do without ALPN. */
    internal constructor(config: TlsClientConfig, lookup: HostLookup, alpn: Alpn = Alpn.Platform) : this(config) {
        this.lookup = lookup
        this.alpn = alpn
    }

    /** Loaded on the first connection: the platform store is read from disk. */
    private val trust: X509TrustManager by lazy { config.trust.trustManager() }

    /** The platform's host-aware check of [trust], on Android; null on the JVM. */
    private val hostAware: HostAwareTrust? by lazy { HostAwareTrust.find(trust) }

    override val schemes: Set<CoapScheme> = setOf(CoapScheme.COAPS_TCP)

    /**
     * Connects to [peer], runs the TLS handshake and returns the secure connection. A host name is looked up as
     * [KtorTcpConnector.connect] does; the handshake runs with the first of its addresses that accepts.
     *
     * @throws IllegalArgumentException for anything but a `coaps+tcp` [Endpoint.Tcp], and on Android before API level
     *   29 for a port other than 5684 unless [TlsClientConfig.allowsAnyPortWithoutAlpn] is set; nothing is sent then.
     * @throws SSLHandshakeException when the server's certificate is refused, whose causes say whether it is not
     *   trusted, does not name the host or was refused by the pinner; when the server refuses the handshake, with the
     *   alert it sent; or when it did not select `coap`. Other failures of the handshake, a timeout among them, are
     *   another [SSLException].
     * @throws IOException when the TCP connection fails.
     * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST] when the host has no address.
     */
    override suspend fun connect(peer: Endpoint): Connection {
        require(peer is Endpoint.Tcp && peer.usesTls) { "A TLS connector reaches only coaps+tcp peers, not $peer" }
        val needsAlpn = !Alpn.isOptionalOn(peer.port) && !config.allowsAnyPortWithoutAlpn
        require(alpn.isSupported || !needsAlpn) {
            "coaps+tcp on port ${peer.port} needs ALPN `${CoapScheme.ALPN}` (RFC 8323 §8.2), which this platform's TLS does " +
                "not have (Android before API level 29); only port ${CoapScheme.COAPS_TCP.defaultPort} implies coaps+tcp " +
                "without it. Set TlsClientConfig.allowsAnyPortWithoutAlpn for a server that accepts clients without ALPN"
        }
        val (check, engine) = withContext(Dispatchers.IO) {
            val check = ServerCertificateCheck(trust, peer.host, config.pinner, hostAware)
            check to tlsContext(config.identity, check).clientEngine(peer.host, alpn)
        }
        val stream = TlsStream(connectTcp(peer), engine)
        try {
            // The certificate is checked in there, and the client's key signs: too much for the main thread of an app.
            withContext(Dispatchers.IO) { stream.handshake(config.handshakeTimeout) }
            if (needsAlpn && !alpn.isCoap(engine)) {
                throw SSLHandshakeException("$peer did not select the ALPN protocol `${CoapScheme.ALPN}`, which RFC 8323 §8.2 requires on this port")
            }
            val chain = check.validatedChain
                ?: throw SSLPeerUnverifiedException("The TLS handshake with $peer ended without a validated certificate")
            log.debug { "${engine.session.protocol} to $peer with ${engine.session.cipherSuite}, server ${chain[0].subjectX500Principal}" }
            return TlsConnection(stream, peer, PeerIdentity.Certificate(chain.map { it.encoded }))
        } catch (e: Throwable) {
            stream.close()
            throw e
        }
    }

    private suspend fun connectTcp(peer: Endpoint.Tcp) = own?.use().let { use ->
        try {
            lookup.connect(peer.host) { address -> connectTcp(SocketAddress(address, peer.port), peer, selector) { use?.complete() } }
        } catch (e: Throwable) {
            use?.complete()
            throw e
        }
    }

    /** Releases the connector's own selector once the connections it opened are closed too; until then they work on. */
    override suspend fun close() {
        own?.close()
    }

    override fun toString(): String = "KtorTlsConnector"
}
