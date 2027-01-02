package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.common.KcoapException
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
import dev.kcoap.crypto.pq.PostQuantumCryptoBackend
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.AuthenticationKind
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.LocalCredential
import dev.kcoap.edhoc.TrustedCredentials
import dev.kcoap.oscore.ClientRederivation
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.oscore.SequenceNumberStore
import dev.kcoap.oscore.ServerRederivation
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorTcpConnector
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorTlsConnector
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.net.DatagramSocket
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.atomic.AtomicInteger
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.createTempDirectory
import kotlin.io.path.deleteRecursively
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The examples of `docs/getting-started.md`, compiled and run over real UDP sockets on the loopback interface,
 * with the platform's cryptography. Each function is the document's, with the port as a parameter where the
 * document writes 5683, and `println` collected for the assertions. What two of its examples have in common is a function
 * of its own here.
 */
class GettingStartedExamplesTest {
    private val output = mutableListOf<String>()
    private fun println(line: Any?) {
        output += line.toString()
    }

    private fun freePort(): Int = DatagramSocket(0).use { it.localPort }

    // ---------------------------------------------------------------- as in the document

    suspend fun helloServer(scope: CoroutineScope, port: Int): CoapServer =
        CoapServer(KtorUdpTransport.bind("0.0.0.0", port), scope) {
            resource("hello") { get { CoapResponse.content("Hello") } }
        }

    suspend fun helloClient(scope: CoroutineScope, port: Int) {
        val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { requestTimeout = 5.seconds })
        try {
            println(client.get("coap://127.0.0.1:$port/hello").payloadAsText())
        } catch (e: KcoapException) { // here a CoapException, whose reason says what failed
            println("Failed: ${e.message}")
        } finally {
            client.close()
        }
    }

    val crypto = DefaultCryptoBackend()

    suspend fun oscoreServer(scope: CoroutineScope, masterSecret: ByteArray, port: Int): CoapServer {
        val clients = ServerRederivation(
            listOf( // one entry for each client, with a Master Secret and a Recipient ID of its own
                SecurityContextParameters(
                    masterSecret = masterSecret,
                    senderId = byteArrayOf(0x01),
                    recipientId = byteArrayOf(0x00),
                ),
            ),
            crypto,
        )
        return lights(scope, OscoreServer(clients), port)
    }

    // The rest of the document's oscoreServer, which "With stored sequence numbers" uses too.
    private suspend fun lights(scope: CoroutineScope, security: OscoreServer, port: Int): CoapServer {
        val config = CoapServerConfig(security = security)
        return CoapServer(KtorUdpTransport.bind("0.0.0.0", port), scope, config) {
            resource("lights") { get { CoapResponse.content("on") } } // OSCORE only: the default with security
            resource("status") {
                access = AccessPolicy.Public // anyone, with or without OSCORE
                get { CoapResponse.content("up") }
            }
        }
    }

    // Once per process, shared by every client that talks to that server.
    fun lightsServer(masterSecret: ByteArray) = ClientRederivation(
        SecurityContextParameters(
            masterSecret = masterSecret,
            senderId = byteArrayOf(0x00),
            recipientId = byteArrayOf(0x01),
        ),
        crypto,
    )

    suspend fun oscoreClient(scope: CoroutineScope, server: ClientRederivation, port: Int) =
        oscoreClient(scope, OscoreClient(server), port)

    // The rest of the document's oscoreClient, for either security.
    private suspend fun oscoreClient(scope: CoroutineScope, oscore: OscoreClient, port: Int) {
        val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { security = oscore })
        println(client.get("coap://127.0.0.1:$port/lights").payloadAsText())
        client.close()
    }

    suspend fun serverContexts(masterSecret: ByteArray, store: SequenceNumberStore): InMemoryContextRepository {
        val context = SecurityContext.derive(
            SecurityContextParameters(
                masterSecret = masterSecret,
                senderId = byteArrayOf(0x01),
                recipientId = byteArrayOf(0x00),
            ),
            crypto,
            sequenceStore = store, // durable
        )
        return InMemoryContextRepository().apply { add(context) }
    }

    // Once per process, shared by every client that talks to that server (below).
    suspend fun clientContext(masterSecret: ByteArray, store: SequenceNumberStore): SecurityContext =
        SecurityContext.derive(
            SecurityContextParameters(
                masterSecret = masterSecret,
                senderId = byteArrayOf(0x00),
                recipientId = byteArrayOf(0x01),
            ),
            crypto,
            sequenceStore = store, // durable
        )

    fun credential(subject: String, kid: Byte, keys: KeyPair): LocalCredential {
        val key = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, keys.publicKey, kid = byteArrayOf(kid))
        return LocalCredential(
            AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
            CredentialIdentifier.KeyId(byteArrayOf(kid)),
            keys.privateKey,
            AuthenticationKind.SIGNATURE,
        )
    }

    fun initiatorConfig(client: LocalCredential, server: LocalCredential) = EdhocInitiatorConfig(
        method = EdhocMethod.SIGNATURE_SIGNATURE,
        cipherSuites = listOf(CipherSuite.SUITE_0),
        credentials = listOf(client),
        credentialResolver = TrustedCredentials(crypto, listOf(server.credential)),
    )

    fun responderConfig(server: LocalCredential, client: LocalCredential) = EdhocResponderConfig(
        methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
        cipherSuites = listOf(CipherSuite.SUITE_0),
        credentials = listOf(server),
        credentialResolver = TrustedCredentials(crypto, listOf(client.credential)),
    )

    /** The key pair in [file], made when there is none. Whoever reads the file can pretend to be this side. */
    suspend fun storedKeys(file: Path): KeyPair {
        if (!Files.exists(file)) {
            val made = crypto.generateKeyPair(KeyType.ED25519)
            val both = (made.privateKey as SoftwarePrivateKey).encoded() + made.publicKey // 32 bytes each
            val ownerOnly = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            val isPosix = "posix" in file.fileSystem.supportedFileAttributeViews() // not on Windows
            Files.write(if (isPosix) Files.createFile(file, ownerOnly) else Files.createFile(file), both)
        }
        val stored = Files.readAllBytes(file)
        return crypto.importKeyPair(KeyType.ED25519, stored.copyOfRange(0, 32), stored.copyOfRange(32, 64))
    }

    suspend fun edhocServer(scope: CoroutineScope, config: EdhocResponderConfig, port: Int): CoapServer {
        val contexts = InMemoryContextRepository() // one context per handshake, 20 000 at most
        val edhoc = EdhocServer(config, crypto, contexts)
        val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
        return CoapServer(KtorUdpTransport.bind("0.0.0.0", port), scope, CoapServerConfig(security = security)) {
            resource(".well-known") { add(EdhocResource(edhoc)) } // POST /.well-known/edhoc, public
            resource("lights") {
                get {
                    val peer = (securityIdentity as EdhocIdentity).peerCredential // who EDHOC authenticated
                    CoapResponse.content("on for ${peer.claimsSet?.subject}")
                }
            }
        }
    }

    suspend fun edhocClient(scope: CoroutineScope, config: EdhocInitiatorConfig, port: Int) {
        val peers = PeerSecurity()
        val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { security = peers })
        val server = CoapUri.parse("coap://127.0.0.1:$port")
        // message_1 and message_2 here; message_3 rides on the first OSCORE request (RFC 9668).
        val (_, protection) = EdhocClientHandshake.over(client, server, config, crypto).runCombined()
        peers.install(client, server, protection)
        println(client.get("coap://127.0.0.1:$port/lights").payloadAsText())
        client.close()
    }

    // Every target: ML-KEM and ML-DSA in common Kotlin, everything else from the platform.
    val postQuantum = PostQuantumCryptoBackend(classical = DefaultCryptoBackend())

    // JVM and Android: the same algorithms from Bouncy Castle, which is faster.
    val postQuantumOnTheJvm = BouncyCastleCryptoBackend(classical = DefaultCryptoBackend())

    fun reliableClient(scope: CoroutineScope): CoapClient =
        CoapClient(listOf(KtorTcpConnector(), KtorTlsConnector(), KtorWebSocketConnector()), scope)

    // ---------------------------------------------------------------- what the document says in words

    // "Pass postQuantum wherever crypto goes above, list CipherSuite.SUITE_PQC_1 in the configurations, give each
    // side an ML-DSA-44 credential", and "takes run()": credential, the two configurations, edhocServer and
    // edhocClient so changed.

    suspend fun postQuantumCredential(subject: String, kid: Byte): LocalCredential {
        val keys = postQuantum.generateKeyPair(KeyType.ML_DSA_44)
        val key = CoseKey(
            CoseKeyType.AKP, null, keys.publicKey, kid = byteArrayOf(kid), algorithm = SignatureAlgorithm.ML_DSA_44.coseId,
        )
        return LocalCredential(
            AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
            CredentialIdentifier.KeyId(byteArrayOf(kid)),
            keys.privateKey,
            AuthenticationKind.SIGNATURE,
        )
    }

    fun postQuantumInitiatorConfig(client: LocalCredential, server: LocalCredential) = EdhocInitiatorConfig(
        method = EdhocMethod.SIGNATURE_SIGNATURE,
        cipherSuites = listOf(CipherSuite.SUITE_PQC_1),
        credentials = listOf(client),
        credentialResolver = TrustedCredentials(postQuantum, listOf(server.credential)),
    )

    fun postQuantumResponderConfig(server: LocalCredential, client: LocalCredential) = EdhocResponderConfig(
        methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
        cipherSuites = listOf(CipherSuite.SUITE_PQC_1),
        credentials = listOf(server),
        credentialResolver = TrustedCredentials(postQuantum, listOf(client.credential)),
    )

    suspend fun postQuantumServer(scope: CoroutineScope, config: EdhocResponderConfig, port: Int): CoapServer {
        val contexts = InMemoryContextRepository()
        val edhoc = EdhocServer(config, postQuantum, contexts)
        val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
        return CoapServer(KtorUdpTransport.bind("0.0.0.0", port), scope, CoapServerConfig(security = security)) {
            resource(".well-known") { add(EdhocResource(edhoc)) }
            resource("lights") {
                get {
                    val peer = (securityIdentity as EdhocIdentity).peerCredential
                    CoapResponse.content("on for ${peer.claimsSet?.subject}")
                }
            }
        }
    }

    /** As edhocClient, with run(); [wire] only records what the client's endpoint sends and receives. */
    suspend fun postQuantumClient(scope: CoroutineScope, config: EdhocInitiatorConfig, port: Int, wire: MessageInterceptor) {
        val peers = PeerSecurity()
        val client = CoapClient(
            KtorUdpTransport.bind(), scope, CoapClientConfig { security = peers },
            CoapEndpointConfig { interceptors = listOf(wire) },
        )
        val server = CoapUri.parse("coap://127.0.0.1:$port")
        val session = EdhocClientHandshake.over(client, server, config, postQuantum).run()
        peers.install(client, server, OscoreClient(session.oscore))
        println(client.get("coap://127.0.0.1:$port/lights").payloadAsText())
        client.close()
    }

    // ---------------------------------------------------------------- the checks

    @Test
    fun theFirstServerAndClientExchangeAGreeting() = onLoopback { scope ->
        val port = freePort()
        val server = helloServer(scope, port)
        helloClient(scope, port)
        server.close()

        assertEquals(listOf("Hello"), output)
    }

    @Test
    fun aRequestNobodyAnswersEndsInACoapExceptionCaughtAsKcoapException() = onLoopback { scope ->
        helloClient(scope, freePort()) // nothing listens there

        val line = output.single()
        assertTrue(line.startsWith("Failed: No response from "), line)
    }

    @Test
    fun anOscoreClientReachesTheServerThatSharesItsMasterSecret() = onLoopback { scope ->
        val port = freePort()
        val masterSecret = crypto.randomBytes(16)
        val server = oscoreServer(scope, masterSecret, port)
        oscoreClient(scope, lightsServer(masterSecret), port)
        val plain = CoapClient(KtorUdpTransport.bind(), scope)
        val refused = plain.get("coap://127.0.0.1:$port/lights")
        val status = plain.get("coap://127.0.0.1:$port/status")
        plain.close()
        server.close()

        assertEquals(listOf("on"), output)
        assertEquals(CoapCode.UNAUTHORIZED, refused.code, "without OSCORE the resource is refused")
        assertEquals("up", status.payloadAsText())
    }

    @Test
    fun eitherSideOfTheOscoreExampleCanRestartWithoutStoringAnything() = onLoopback { scope ->
        val port = freePort()
        val masterSecret = crypto.randomBytes(16)
        val server = oscoreServer(scope, masterSecret, port)
        val association = lightsServer(masterSecret)
        oscoreClient(scope, association, port)
        server.close()
        val restarted = oscoreServer(scope, masterSecret, port)
        oscoreClient(scope, association, port)
        oscoreClient(scope, lightsServer(masterSecret), port) // the client's process started again
        restarted.close()

        assertEquals(listOf("on", "on", "on"), output)
    }

    /** The first example of kcoap-oscore/README.md, between the client and the server of this page. */
    @Test
    fun theExampleOfTheOscoreReadmeWorksToo() = onLoopback { scope ->
        val port = freePort()
        val masterSecret = crypto.randomBytes(16)

        // Server: one entry for each client, with a Master Secret and a Recipient ID of its own.
        val clients = ServerRederivation(
            listOf(
                SecurityContextParameters(masterSecret, senderId = byteArrayOf(0x01), recipientId = byteArrayOf(0x00)),
            ),
            crypto,
        )
        val server = OscoreServer(clients)

        // Client: one object for each server, for as long as the process runs.
        val association = ClientRederivation(
            SecurityContextParameters(masterSecret, senderId = byteArrayOf(0x00), recipientId = byteArrayOf(0x01)),
            crypto,
        )
        val client = OscoreClient(association)

        val running = lights(scope, server, port)
        oscoreClient(scope, client, port)
        running.close()

        assertEquals(listOf("on"), output)
    }

    @Test
    fun clientsThatShareOneStoredContextKeepItsSequenceNumbersApart() = onLoopback { scope ->
        val port = freePort()
        val masterSecret = crypto.randomBytes(16)
        val contexts = serverContexts(masterSecret, EphemeralSequenceNumberStore())
        val server = lights(scope, OscoreServer(contexts), port)
        val context = clientContext(masterSecret, EphemeralSequenceNumberStore())
        oscoreClient(scope, OscoreClient(context), port)
        oscoreClient(scope, OscoreClient(context), port) // a second screen, say: the next sequence number
        server.close()

        assertEquals(listOf("on", "on"), output, "the server's replay window accepts both")
    }

    @OptIn(ExperimentalPathApi::class)
    @Test
    fun anEdhocHandshakeGivesTheClientOscoreAndTheServerTheClientsCredential() = onLoopback { scope ->
        val port = freePort()
        val directory = createTempDirectory("kcoap-keys")
        val files = listOf("client.key", "server.key").map(directory::resolve)
        val made = files.map { storedKeys(it) }
        val (clientKeys, serverKeys) = files.map { storedKeys(it) } // read again, as after a restart
        assertContentEquals(made[0].publicKey, clientKeys.publicKey)
        if ("posix" in directory.fileSystem.supportedFileAttributeViews()) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(files[0])))
        }
        directory.deleteRecursively()
        val clientCredential = credential("client", 0x0c, clientKeys)
        val serverCredential = credential("server", 0x05, serverKeys)
        val known = AuthenticationCredential.ccs(clientCredential.credential.encoded)
        assertEquals("client", known.claimsSet?.subject, "what the other side gets")
        val server = edhocServer(scope, responderConfig(serverCredential, clientCredential), port)
        edhocClient(scope, initiatorConfig(clientCredential, serverCredential), port)
        server.close()

        assertEquals(listOf("on for client"), output)
    }

    @Test
    fun thePostQuantumBackendRunsSuiteMinus24AndTheClassicalSuites() = runBlocking {
        val method = EdhocMethod.SIGNATURE_SIGNATURE
        assertTrue(postQuantum.supports(KemAlgorithm.ML_KEM_512))
        assertTrue(CipherSuite.SUITE_PQC_1.isSupportedBy(postQuantum, method))
        assertTrue(CipherSuite.SUITE_2.isSupportedBy(postQuantum, method))
        assertFalse(CipherSuite.SUITE_PQC_1.isSupportedBy(crypto, method), "not without Bouncy Castle")
    }

    @Test
    fun suiteMinus24RunsTheSequentialFlowOverCoapWithItsLargeMessagesBlockWise() = onLoopback { scope ->
        val port = freePort()
        val clientCredential = postQuantumCredential("client", 0x0c)
        val serverCredential = postQuantumCredential("server", 0x05)
        val block1Sent = AtomicInteger()
        val block2Received = AtomicInteger()
        val wire = object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage {
                if (CoapOptions.BLOCK1.number in message.options) block1Sent.incrementAndGet()
                return message
            }

            override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage {
                if (CoapOptions.BLOCK2.number in message.options) block2Received.incrementAndGet()
                return message
            }
        }
        val server = postQuantumServer(scope, postQuantumResponderConfig(serverCredential, clientCredential), port)
        postQuantumClient(scope, postQuantumInitiatorConfig(clientCredential, serverCredential), port, wire)
        server.close()

        assertEquals(listOf("on for client"), output)
        assertTrue(block2Received.get() > 1, "message_2 (ML-KEM-512 ciphertext, ML-DSA-44 signature) came block-wise")
        assertTrue(block1Sent.get() > 1, "message_3 (an ML-DSA-44 signature) went block-wise")
    }

    @Test
    fun aClientOfTheReliableTransportsServesTheirSchemes() = onLoopback { scope ->
        val listener = KtorTcpListener.bind("127.0.0.1")
        val server = CoapServer(listOf(listener), scope) {
            resource("hello") { get { CoapResponse.content("Hello") } }
        }
        val client = reliableClient(scope)
        try {
            val greeting = client.get("coap+tcp://127.0.0.1:${listener.localEndpoint.port}/hello").payloadAsText()
            val refused = assertFailsWith<CoapException> { client.get("coaps://127.0.0.1:1/x") }

            assertEquals("Hello", greeting)
            assertEquals(CoapException.Reason.TRANSPORT_UNAVAILABLE, refused.reason, "no DTLS yet: refused before sending")
        } finally {
            client.close()
            server.close()
        }
    }

    private fun onLoopback(block: suspend (CoroutineScope) -> Unit) = runBlocking(Dispatchers.IO) {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            withTimeout(60.seconds) { block(scope) }
        } finally {
            scope.cancel()
        }
    }
}
