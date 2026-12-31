package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.test.TestScope
import kotlin.random.Random
import kotlin.time.Duration

/**
 * A CoAP server with the EDHOC resource and protected resources, and a client that runs EDHOC with it and sends its
 * other requests under [security]: both real, on [link], in virtual time.
 *
 * - `/lights` answers "on"; `/slow` answers once [slowGate] opens; `/firmware` keeps what is PUT to it in [stored].
 * - [edhocStack] takes a `link` to run on, or with `udp` a network on which the two see each other's bare addresses;
 *   `via` puts something between them: it gets the server's URI and returns the one the client uses. `proxy` gets
 *   that one and returns the client's proxy.
 * - [sent] holds the client's messages as it sends them, before anything the network does to them.
 */
internal class EdhocStack private constructor(
    val peers: Peers,
    val contexts: CountingContexts,
    val edhoc: EdhocServer,
    private val origin: String,
    val server: CoapServer,
    val client: CoapClient,
    val security: PeerSecurity,
    val sent: List<CoapMessage>,
    val received: List<CoapMessage>,
    val stored: List<ByteArray>,
    val handled: List<String>,
    val slowGate: CompletableDeferred<Unit>,
    private val crypto: CryptoBackend,
) {
    val base: CoapUri = CoapUri.parse(origin)

    fun uri(path: String): String = origin + path

    fun handshake(
        config: EdhocInitiatorConfig = peers.initiatorConfig(),
        path: String = EdhocOverCoap.WELL_KNOWN_PATH,
        keepsSessionKeys: Boolean = false,
    ) = EdhocClientHandshake.over(client, base, config, crypto, path, keepsSessionKeys = keepsSessionKeys)

    /**
     * Runs message_1 and message_2 and installs the protection, whose first request brings message_3.
     */
    suspend fun startCombined(config: EdhocInitiatorConfig = peers.initiatorConfig()): CombinedRequestSecurity {
        val (_, protection) = handshake(config).runCombined()
        security.install(client, base, protection)
        return protection
    }

    /** The client's requests in the order of their first transmission, retransmissions left out. */
    fun requests(): List<CoapMessage> = sent.filter { it.isRequest }.distinctBy { it.messageId to it.tokenHex() }

    /** The POSTs to the EDHOC resource that carry message_3 or an error, not message_1, by their first block. */
    fun continuations(): List<CoapMessage> = requests().filter {
        val block = it.options.block1 ?: it.options.qBlock1
        it.options.path.endsWith("/edhoc") && (block?.number ?: 0L) == 0L && it.payload.firstOrNull() != 0xF5.toByte()
    }

    suspend fun close() {
        client.close()
        server.close()
    }

    companion object {
        private fun CoapMessage.tokenHex() = token.joinToString(",")

        suspend fun TestScope.edhocStack(
            crypto: CryptoBackend = InstantCrypto(DefaultCryptoBackend()),
            link: InMemoryLink = InMemoryLink.Datagrams(InMemoryNetwork(backgroundScope, Random(1))),
            peers: Peers? = null,
            udp: InMemoryNetwork? = null,
            front: InMemoryLink? = null,
            via: suspend (String) -> String = { it },
            proxy: suspend (String) -> CoapUri? = { null },
            edhocName: String = "edhoc",
            unprotectedPaths: Set<String> = setOf("/${EdhocOverCoap.WELL_KNOWN_PATH}"),
            allowUnprotected: Boolean = false,
            qBlock: QBlockClientConfig = QBlockClientConfig(),
            amplification: AmplificationPolicy = AmplificationPolicy.Q_BLOCK_BURSTS,
            responseCache: ResponseCacheConfig? = null,
            requestTimeout: Duration? = null,
            repository: MutableSecurityContextRepository = InMemoryContextRepository(),
            clientLimits: CoapEndpointConfig.Builder.() -> Unit = {},
            edhoc: suspend (Peers, CountingContexts) -> EdhocServer = { them, contexts ->
                EdhocServer(them.responderConfig(), crypto, contexts, timeSource = testScheduler.timeSource)
            },
        ): EdhocStack {
            val credentials = peers ?: Peers.create(crypto)
            val contexts = CountingContexts(repository)
            val edhocServer = edhoc(credentials, contexts)
            val stored = mutableListOf<ByteArray>()
            val handled = mutableListOf<String>()
            val slowGate = CompletableDeferred<Unit>()
            val serverSide = if (udp == null) link.server() else null
            val serverTransport = udp?.attach()
            val serverEndpoint = CoapEndpoint(
                backgroundScope,
                CoapEndpointConfig { timeSource = testScheduler.timeSource; random = Random(1) },
                serverSide?.transport ?: serverTransport, serverSide?.connectors.orEmpty(), serverSide?.listeners.orEmpty(),
            )
            val serverConfig = CoapServerConfig(
                security = CombinedRequestServer(edhocServer, OscoreServer(contexts)), amplification = amplification,
                qBlock = QBlockServerConfig(isEnabled = qBlock.isEnabled, withMessageSecurity = qBlock.withMessageSecurity),
            )
            val server = CoapServer(serverEndpoint, serverConfig) {
                resource(".well-known") { add(EdhocResource(edhocServer, edhocName)) }
                resource("lights") { get { handled += "lights"; CoapResponse.content("on") } }
                resource("slow") {
                    get {
                        handled += "slow"
                        slowGate.await()
                        CoapResponse.content("done")
                    }
                }
                resource("firmware") {
                    put {
                        stored += payload
                        CoapResponse.changed()
                    }
                    get { CoapResponse.content(stored.last()) }
                }
            }
            val sent = mutableListOf<CoapMessage>()
            val received = mutableListOf<CoapMessage>()
            val clientSide = front?.client() ?: if (udp == null) link.client() else null
            val clientEndpointConfig = CoapEndpointConfig {
                clientLimits()
                timeSource = testScheduler.timeSource
                random = Random(2)
                interceptors = listOf(object : MessageInterceptor {
                    override fun onSend(to: Endpoint, message: CoapMessage) = message.also { sent += it }
                    override fun onReceive(from: Endpoint, message: CoapMessage) = message.also { received += it }
                })
            }
            val security = PeerSecurity(unprotectedPaths, allowUnprotected)
            val origin = via(serverTransport?.localEndpoint?.let { "coap://${it.host}:${it.port}" } ?: link.uri)
            val clientProxy = proxy(origin)
            val client = CoapClient(
                CoapEndpoint(
                    backgroundScope, clientEndpointConfig,
                    clientSide?.transport ?: udp?.attach(), clientSide?.connectors.orEmpty(), clientSide?.listeners.orEmpty(),
                ),
                CoapClientConfig {
                    this.security = security
                    this.qBlock = qBlock
                    this.responseCache = responseCache
                    this.requestTimeout = requestTimeout
                    this.proxy = clientProxy
                    resolver = EndpointResolver { uri ->
                        val resolved = EndpointResolver.Default.resolve(uri)
                        clientSide?.peer(resolved) ?: resolved
                    }
                },
            )
            return EdhocStack(
                credentials, contexts, edhocServer, origin, server, client, security, sent, received, stored, handled, slowGate, crypto,
            )
        }
    }
}

/** A context repository that counts the contexts EDHOC [added], one per completed session. */
internal class CountingContexts(
    private val delegate: MutableSecurityContextRepository = InMemoryContextRepository(),
) : MutableSecurityContextRepository by delegate {
    var added = 0
        private set

    override suspend fun addIfAbsent(context: SecurityContext): Boolean = delegate.addIfAbsent(context).also { if (it) added++ }
}
