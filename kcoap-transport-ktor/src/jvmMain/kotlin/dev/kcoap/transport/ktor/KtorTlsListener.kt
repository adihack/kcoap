package dev.kcoap.transport.ktor

import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.KcoapException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import io.ktor.network.selector.SelectorManager
import java.io.IOException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withContext

/**
 * Accepts TLS connections for `coaps+tcp` (RFC 8323 §8.2, §9.1) on the JVM and Android, with the platform's own TLS
 * (JSSE) over ktor-network's sockets: TLS 1.3 and 1.2, the cipher suites RFC 9325 §4.2 recommends and the ALPN protocol
 * `coap`. Each accepted peer is an [Endpoint.Tcp] with [Endpoint.Tcp.usesTls], and its
 * [peerIdentity][Connection.peerIdentity] the certificate it showed, if it was asked for one
 * ([TlsServerConfig.clientCertificates]) and did, with the path to the trust anchor that vouched for it.
 *
 * ```
 * val identity = TlsIdentity(keyStore, password)
 * val listener = KtorTlsListener.bind(TlsServerConfig(identity), port = 5684)
 * val server = CoapServer(listOf(listener), scope) { ... }
 * ```
 *
 * Handshakes run beside each other, so a client that is slow or never finishes keeps nobody waiting
 * ([TlsServerConfig.maxPendingHandshakes], [TlsServerConfig.handshakeTimeout]). One that fails is logged at DEBUG and
 * passed over. A client may resume its session, for an hour at most; its certificate is the one of the first handshake
 * then. A renegotiation ends the connection.
 *
 * @property config the server's certificate, the clients it admits, and the limits.
 */
public class KtorTlsListener private constructor(
    public val config: TlsServerConfig,
    private val acceptor: TcpAcceptor,
    private val context: SSLContext,
    private val clientTrust: X509TrustManager?,
    private val alpn: Alpn,
    loggerFactory: LoggerFactory,
) : ConnectionListener {
    private val log = loggerFactory.logger(LogTags.TRANSPORT)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val places = Semaphore(config.maxPendingHandshakes)

    /** From the handshakes to [accept]. Without a buffer, so that one nobody takes keeps its place among them. */
    private val accepted = Channel<Result<Connection>> { undelivered ->
        undelivered.onSuccess { CLOSES.launch { it.close() } }
    }

    override val scheme: CoapScheme get() = CoapScheme.COAPS_TCP

    /** The address and port the listener is bound to. */
    public val localEndpoint: Endpoint.Tcp = tlsEndpointOf(acceptor.local)

    /**
     * The next connection whose handshake is done, or null once the listener is closed.
     *
     * @throws IOException when the socket fails, for example because the process may open no more descriptors.
     */
    override suspend fun accept(): Connection? = accepted.receiveCatching().getOrNull()?.getOrThrow()

    private suspend fun acceptConnections() {
        while (true) {
            places.acquire()
            val raw = try {
                acceptor.accept(::tlsEndpointOf) ?: return
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                places.release()
                // Whoever accepts decides when to try again.
                accepted.send(Result.failure(e))
                continue
            }
            // Started in any case, since it closes the connection, and not here: a client that comes while others wait has
            // sent its first message already, and the work for that would keep the next one waiting.
            @OptIn(DelicateCoroutinesApi::class)
            scope.launch(start = CoroutineStart.ATOMIC) {
                try {
                    secure(raw)?.let { accepted.send(Result.success(it)) }
                } finally {
                    places.release()
                }
            }
        }
    }

    /** The server's part of the handshake over [raw]; null when that fails, which is the client's business. */
    private suspend fun secure(raw: ByteStreamConnection): Connection? {
        val engine = context.serverEngine(config.clientCertificates, alpn)
        val stream = TlsStream(raw, engine)
        try {
            stream.handshake(config.handshakeTimeout)
            if (needsAlpn(config, localEndpoint.port) && !alpn.isCoap(engine)) {
                throw SSLHandshakeException("the client did not offer the ALPN protocol `${CoapScheme.ALPN}`, which RFC 8323 §8.2 requires on this port")
            }
            val identity = identityOf(engine)
            log.debug { "Accepted ${engine.session.protocol} from ${raw.remote} with ${engine.session.cipherSuite}, client $identity" }
            return TlsConnection(stream, raw.remote, identity)
        } catch (e: Throwable) {
            stream.close()
            if (e is CancellationException || e !is Exception) throw e
            log.debug { "The TLS handshake with ${raw.remote} failed: ${e.message}" }
            return null
        }
    }

    /** The client's certificate, from the session, since a resumed one does not show it to the trust manager again. */
    private fun identityOf(engine: SSLEngine): PeerIdentity {
        val trust = clientTrust ?: return PeerIdentity.None
        val sent = try {
            engine.session.peerCertificates.map { it as X509Certificate }
        } catch (e: SSLPeerUnverifiedException) {
            return PeerIdentity.None
        }
        return PeerIdentity.Certificate(certificatePath(sent, trust.acceptedIssuers).map { it.encoded })
    }

    /**
     * Stops accepting, and ends handshakes that are not done. Connections already accepted stay open; the listener's own
     * selector is released once they are closed too.
     */
    override suspend fun close() {
        if (!acceptor.close()) return
        accepted.cancel()
        scope.cancel()
        log.info { "Closed TLS listener $localEndpoint" }
    }

    override fun toString(): String = "KtorTlsListener($localEndpoint)"

    public companion object {
        /**
         * Binds a TLS listener to [host], an IP address or a name of this host, and [port] (0 picks a free one; RFC 8323
         * §8.2 uses 5684 by default). `0.0.0.0`, the default, and `::` serve IPv4 and IPv6 peers.
         *
         * @param selector the ktor selector to use, which must stay open as long as the listener and its connections;
         *   when null, the listener creates one, on a thread of its own, and closes it when it and they are closed.
         * @throws IllegalArgumentException on Android before API level 29, whose TLS has no ALPN, for a port other than
         *   5684 unless [TlsServerConfig.allowsAnyPortWithoutAlpn] is set.
         * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST] when [host] is a name without an address.
         * @throws IOException when the socket cannot be bound, for example because the port is taken.
         */
        @Throws(KcoapException::class, IOException::class, CancellationException::class)
        public suspend fun bind(
            config: TlsServerConfig,
            host: String = "0.0.0.0",
            port: Int = 0,
            selector: SelectorManager? = null,
            loggerFactory: LoggerFactory = LoggerFactory.Global,
        ): KtorTlsListener = bind(config, host, port, selector, loggerFactory, Alpn.Platform)

        internal suspend fun bind(
            config: TlsServerConfig,
            host: String,
            port: Int,
            selector: SelectorManager?,
            loggerFactory: LoggerFactory,
            alpn: Alpn,
        ): KtorTlsListener {
            require(alpn.isSupported || !needsAlpn(config, port)) {
                "coaps+tcp on port $port needs ALPN `${CoapScheme.ALPN}` (RFC 8323 §8.2), which this platform's TLS does not " +
                    "have (Android before API level 29). Use port ${CoapScheme.COAPS_TCP.defaultPort}, or set " +
                    "TlsServerConfig.allowsAnyPortWithoutAlpn"
            }
            val log = loggerFactory.logger(LogTags.TRANSPORT)
            val (context, clientTrust) = withContext(Dispatchers.IO) {
                val clientTrust = config.clientCertificates.trustOrNull?.trustManager()
                val context = tlsContext(config.identity, clientTrust)
                context.serverSessionContext?.sessionTimeout = SESSION_SECONDS
                context to clientTrust
            }
            val acceptor = TcpAcceptor.bind(host, port, selector, log)
            return KtorTlsListener(config, acceptor, context, clientTrust, alpn, loggerFactory).also { listener ->
                listener.scope.launch { listener.acceptConnections() }
                log.info { "Listening for TLS on ${listener.localEndpoint}" }
            }
        }

        /** The certificate of a client that resumes its session is not checked again, so it should not do so for long. */
        private const val SESSION_SECONDS = 3600

        private fun needsAlpn(config: TlsServerConfig, port: Int) = !Alpn.isOptionalOn(port) && !config.allowsAnyPortWithoutAlpn
    }
}

private fun tlsEndpointOf(address: SocketAddress) = Endpoint.Tcp(address.ip.text, address.port, usesTls = true)
