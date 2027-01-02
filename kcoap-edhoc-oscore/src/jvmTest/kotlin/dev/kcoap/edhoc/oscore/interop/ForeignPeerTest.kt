package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.cose.CwtIssuer
import dev.kcoap.cose.ExpectedSubject
import dev.kcoap.cose.TrustedIssuers
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EadHandler
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.TrustedCredentials
import dev.kcoap.edhoc.oscore.EdhocClientHandshake
import dev.kcoap.edhoc.oscore.PeerSecurity
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorTcpConnector
import dev.kcoap.transport.ktor.KtorUdpTransport
import java.io.File
import java.nio.file.Files
import java.util.Collections
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking

/**
 * What the cross-tests against the foreign peers in `interop/` share: kcoap's client with everything it sent, kcoap's
 * EDHOC server ([UdpDevice]), and the end of all of them. Skipped when Docker or one of [images] is missing.
 */
internal abstract class ForeignPeerTest(private vararg val images: String) {
    protected val crypto = DefaultCryptoBackend()

    /** The directory the containers see as `/conf`. */
    protected val conf: File = Files.createTempDirectory("kcoap-peer").toFile()

    protected val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    protected val cleanUps = mutableListOf<suspend () -> Unit>()
    private val sent = Collections.synchronizedList(mutableListOf<CoapMessage>())

    @BeforeTest
    fun checkImages() = images.forEach(Container::assume)

    @AfterTest
    fun cleanUp() = runBlocking {
        closeEverything()
        scope.cancel()
        conf.deleteRecursively()
        Unit
    }

    /** Closes the clients, servers and containers there are, so that a test of many sessions has one container at a time. */
    protected suspend fun closeEverything() {
        cleanUps.asReversed().forEach { runCatching { it() } }
        cleanUps.clear()
    }

    /** Closes [server] after the test, and keeps what it printed in `build/interop-logs`. */
    protected fun closeAfterTest(server: Container, name: String) {
        cleanUps += {
            File("build/interop-logs").apply { mkdirs() }.resolve("$name.log").writeText(server.logs())
            server.close()
        }
    }

    // ---------------------------------------------------------------- kcoap as client

    /** A kcoap client that protects its requests as [PeerSecurity] says, once a handshake gave it something to do so. */
    protected suspend fun newClient(): Pair<CoapClient, PeerSecurity> {
        val security = PeerSecurity()
        return newClient(security) to security
    }

    /** A kcoap client over UDP and TCP, whose requests [requests] records. */
    protected suspend fun newClient(
        security: ClientMessageSecurity?,
        blockSize: Int? = null,
        parameters: TransmissionParameters = TransmissionParameters.Default,
    ): CoapClient {
        val recorder = object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage) = message.also { sent += it }
        }
        val endpointConfig = CoapEndpointConfig {
            interceptors = listOf(recorder)
            this.parameters = parameters
        }
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val endpoint = CoapEndpoint(scope, endpointConfig, transport, connectors = listOf(KtorTcpConnector()))
        cleanUps += endpoint::close
        val config = CoapClientConfig {
            this.security = security
            preferredBlockSize = blockSize
        }
        return CoapClient(endpoint, config).also { cleanUps += it::close }
    }

    protected suspend fun PeerSecurity.protect(client: CoapClient, server: String, protection: ClientMessageSecurity) {
        install(client, CoapUri.parse(server), protection)
    }

    /** A handshake of [client], which is every one of [own], with [server], of which it expects one of [peers]. */
    protected fun handshake(
        client: CoapClient,
        server: String,
        own: List<PeerIdentity>,
        peers: List<PeerIdentity>,
        method: EdhocMethod = EdhocMethod.STATIC_DH_STATIC_DH,
        suites: List<CipherSuite> = listOf(CipherSuite.SUITE_2),
        eadHandler: EadHandler = EadHandler.None,
    ): EdhocClientHandshake {
        val config = EdhocInitiatorConfig(
            method = method,
            cipherSuites = suites,
            credentials = own.map { it.local },
            credentialResolver = trust(peers),
            eadHandler = eadHandler,
        )
        return EdhocClientHandshake.over(client, CoapUri.parse(server), config, crypto)
    }

    /** The credentials of [peers], but for those with a CWT their issuer, whatever this side was told about the token. */
    private fun trust(peers: List<PeerIdentity>): CredentialResolver {
        val (withToken, others) = peers.partition { it.issuer != null }
        val issuers = withToken.map { CwtIssuer(PeerIdentity.ISSUER, checkNotNull(it.issuer)) }
        val names = withToken.map { it.credential.claimsSet?.subject }
        val validator = if (issuers.isEmpty()) {
            null
        } else {
            TrustedIssuers(crypto, issuers, PeerIdentity.AUDIENCE, ExpectedSubject { it.subject in names })
        }
        // A token that comes as a kid is known here, and still validated.
        val tokens = withToken.filter { !it.local.identifier.isByValue }.map { it.credential.encoded }
        return TrustedCredentials(
            crypto, others.map { it.credential }, cwtValidator = validator, knownCwts = tokens,
        )
    }

    /** The requests of all clients in the order of their first transmission. */
    protected fun requests(): List<CoapMessage> =
        synchronized(sent) { sent.filter { it.isRequest } }.distinctBy { it.messageId to it.token.toList() }

    protected suspend fun CoapClient.read(uri: String): String = get(uri).let { "${it.code} ${it.payloadAsText()}" }

    /**
     * Bodies in both directions, block-wise (RFC 7959), a separate response and an observation (RFC 7641) with the
     * resources that the servers in `interop/` have.
     */
    protected suspend fun exchangeEverything(client: CoapClient, server: String, greeting: String) {
        assertEquals("2.05 Content $greeting", client.read("$server/hello"))
        assertContentEquals(PeerRun.BIG, client.get("$server/big").payload)
        assertEquals(CoapCode.CHANGED, client.put("$server/store", UdpDevice.firmware).code)
        assertContentEquals(UdpDevice.firmware, client.get("$server/store").payload)
        val counts = client.observe("$server/counter").take(4).toList().map { it.payloadAsText() }
        assertEquals(4, counts.distinct().size, "$counts")
        assertEquals("2.05 Content late", client.read("$server/separate"))
    }

    // ---------------------------------------------------------------- kcoap as server

    /** A kcoap server that is every one of [own], trusts [peers], and changes its state every 200 ms, and its URI. */
    protected suspend fun startDevice(
        own: List<PeerIdentity>,
        peers: List<PeerIdentity>,
        methods: Set<EdhocMethod> = setOf(EdhocMethod.STATIC_DH_STATIC_DH),
        suites: List<CipherSuite> = listOf(CipherSuite.SUITE_2),
        sendMessage4: Boolean = false,
        eadHandler: EadHandler = EadHandler.None,
    ): Pair<UdpDevice, String> {
        val port = Container.freePort()
        val trusted = peers.map { it.credential }
        val credentials = own.map { it.local }
        val responder = EdhocResponderConfig(methods, suites, credentials, trust(peers), eadHandler = eadHandler)
        val device = UdpDevice.start(
            scope, crypto, responder, "127.0.0.1", admittedCredentials = trusted.toSet(), port = port,
            sendMessage4 = sendMessage4,
        )
        cleanUps += device::close
        scope.launch {
            while (isActive) {
                delay(200.milliseconds)
                device.changeState()
            }
        }
        return device to "coap://127.0.0.1:$port"
    }

    protected companion object {
        const val EDHOC_PATH: String = "/.well-known/edhoc"
    }
}
