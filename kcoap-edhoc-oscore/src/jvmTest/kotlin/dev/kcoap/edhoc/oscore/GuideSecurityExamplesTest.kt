package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.Gateway
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.CoapException.Reason
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.Cwt
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.cose.CwtIssuer
import dev.kcoap.cose.ExpectedSubject
import dev.kcoap.cose.TrustedIssuers
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.LocalCredential
import dev.kcoap.edhoc.TrustedCredentials
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreIdentity
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import java.util.concurrent.ConcurrentHashMap
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.timeout
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * The examples of `docs/guide-client-server.md` that need keys, compiled and run on virtual time. Its other ones are in
 * kcoap-coap's `GuideExamplesTest`, which has [keepObserving] too.
 */
class GuideSecurityExamplesTest {
    // ---------------------------------------------------------------- as in the guide

    /**
     * The state of [uri], across restarts of the server. [silence] is longer than any pause of the server. [renewKeys]
     * runs when the server does not know the client's keys any more.
     */
    @OptIn(FlowPreview::class) // Flow.timeout
    fun CoapClient.keepObserving(
        uri: String,
        silence: Duration,
        renewKeys: suspend () -> Unit = {},
    ): Flow<CoapResponse> = flow {
        var keysAreLost = false
        while (true) {
            val observation = flow {
                if (keysAreLost) renewKeys()
                keysAreLost = false
                emitAll(observe(uri).timeout(silence))
            }
            emitAll(
                observation.catch { failure ->
                    val reason = (failure as? CoapException)?.reason
                    val isRefused = reason == Reason.UNVERIFIED_RESPONSE || failure.cause is MessageSecurityException
                    if (isRefused) keysAreLost = true
                    val isOver = reason == null || reason == Reason.CLOSED || reason == Reason.TRANSPORT_FAILED
                    if (isOver && failure !is TimeoutCancellationException) throw failure
                },
            )
            delay(5.seconds) // so that a server that is down or refuses is not asked all the time
        }
    }

    suspend fun runEdhoc(client: CoapClient, server: CoapUri, config: EdhocInitiatorConfig, peers: PeerSecurity) {
        val session = EdhocClientHandshake.over(client, server, config, crypto).run()
        peers.install(client, server, OscoreClient(session.oscore))
    }

    /** As [runEdhoc], and again as long as the server is busy, or away behind a proxy. */
    suspend fun renewKeys(client: CoapClient, server: CoapUri, config: EdhocInitiatorConfig, peers: PeerSecurity) {
        while (true) {
            try {
                return runEdhoc(client, server, config, peers)
            } catch (failure: EdhocException) {
                if (!failure.isTransient) throw failure
            }
            delay(5.seconds)
        }
    }

    val contexts = InMemoryContextRepository()
    val revoked: MutableSet<SecurityIdentity> = ConcurrentHashMap.newKeySet()

    val config = CoapServerConfig(
        security = OscoreServer(contexts),
        defaultAccess = AccessPolicy { it.securityIdentity != null && it.securityIdentity !in revoked },
    )

    suspend fun revoke(client: OscoreIdentity, context: SecurityContext, server: CoapServer) {
        revoked += client // 1. what the policy asks
        server.recheckObservations() // 2. each observation that may not go on ends with a protected 4.03
        delay(5.seconds) // 3. leave time for those messages; the policy already refuses the client
        contexts.remove(context) // 4. the context goes
    }

    val trusted: MutableSet<AuthenticationCredential> = ConcurrentHashMap.newKeySet()

    // for EdhocResponderConfig
    val resolver = CredentialResolver { TrustedCredentials(crypto, trusted.toList()).resolve(it) }

    // for CoapServerConfig.defaultAccess
    val onlyTrusted = AccessPolicy { request ->
        val client = request.securityIdentity as? EdhocIdentity
        client != null && client.peerCredential in trusted
    }

    fun revoke(client: AuthenticationCredential, server: CoapServer) {
        trusted -= client // no request and no handshake of the client succeeds from now on
        server.recheckObservations() // its observations end with a protected 4.03
    }

    /** A server that knows its devices by the issuer of their tokens; [config] has the issuer. */
    suspend fun tokenServer(
        transport: DatagramTransport,
        scope: CoroutineScope,
        config: EdhocResponderConfig,
        operators: Set<String>,
        clock: Clock = Clock.System,
    ): CoapServer {
        val contexts = ExpiringContexts(InMemoryContextRepository(), clock) // a context ends when its token does
        // One context for each device, also when it comes back with a new token.
        val oneEach = OneContextPerCredential(contexts, clientOf = { it.verifiedClaims?.subject ?: it })
        val edhoc = EdhocServer(config, crypto, contexts, listener = oneEach)
        val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
        val server = CoapServer(transport, scope, CoapServerConfig(security = security)) {
            resource(".well-known") { add(EdhocResource(edhoc)) }
            resource("valve") {
                access = AccessPolicy { request ->
                    val client = request.securityIdentity as? EdhocIdentity
                    client?.peerCredential?.verifiedClaims?.subject in operators // what the issuer says
                }
                observable()
                get { CoapResponse.content("open") }
            }
        }
        scope.launch {
            while (true) {
                delay(10.minutes)
                server.recheckObservations() // ends those whose token has expired
            }
        }
        return server
    }

    // ---------------------------------------------------------------- run

    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val address = Endpoint.Udp("192.0.2.1", 5683)
    private val uri = CoapUri.parse("coap://192.0.2.1:5683")
    private val state = "coap://192.0.2.1:5683/state"

    private fun TestScope.endpointConfig() = CoapEndpointConfig { timeSource = testScheduler.timeSource }

    /** A server at [address], whose only resource is an observable [state]. */
    private suspend fun TestScope.serve(
        network: InMemoryNetwork,
        config: CoapServerConfig,
        state: String = "on",
        edhoc: EdhocServer? = null,
    ): CoapServer = CoapServer(network.attach(address), backgroundScope, config, endpointConfig()) {
        if (edhoc != null) resource(".well-known") { add(EdhocResource(edhoc)) }
        resource("state") {
            observable()
            get { CoapResponse.content(state) }
        }
    }

    /** As [serve], with EDHOC for the client of [peers]. A new one knows none of the contexts of the one before it. */
    private suspend fun TestScope.serveWithEdhoc(
        network: InMemoryNetwork,
        peers: Peers,
        state: String = "on",
        credentialResolver: CredentialResolver = peers.trustingClient(),
        access: AccessPolicy = AccessPolicy.MessageSecurityRequired,
        maxPendingSessionsPerPeer: Int = 8,
    ): CoapServer {
        val contexts = InMemoryContextRepository()
        val responder = peers.responderConfig(credentialResolver = credentialResolver)
        val edhoc = EdhocServer(
            responder, crypto, contexts, maxPendingSessionsPerPeer = maxPendingSessionsPerPeer,
            timeSource = testScheduler.timeSource,
        )
        val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
        return serve(network, CoapServerConfig(security = security, defaultAccess = access), state, edhoc)
    }

    private suspend fun TestScope.client(
        network: InMemoryNetwork,
        security: ClientMessageSecurity? = null,
        configure: CoapClientConfig.Builder.() -> Unit = {},
    ): CoapClient {
        val config = CoapClientConfig {
            this.security = security
            configure()
        }
        return CoapClient(network.attach(), backgroundScope, config, endpointConfig())
    }

    @Test
    fun observingForGoodRunsEdhocAgainWhenTheServerLostTheKeys() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val peers = Peers.create(crypto)
        val first = serveWithEdhoc(network, peers, "before")
        val security = PeerSecurity()
        val client = client(network, security)
        var handshakes = 0
        suspend fun renewKeys() {
            handshakes++
            runEdhoc(client, uri, peers.initiatorConfig(), security)
        }
        renewKeys()
        val states = Channel<String>(Channel.UNLIMITED)
        val job = backgroundScope.launch {
            client.keepObserving(state, 60.seconds, ::renewKeys).collect { states.send(it.payloadAsText()) }
        }
        assertEquals("before", states.receive())
        first.close()
        // The server is away for so long that a request for keys gets no answer either.
        delay(5.minutes)
        val second = serveWithEdhoc(network, peers, "after")
        assertEquals("after", withTimeout(5.minutes) { states.receive() })
        assertEquals(2, handshakes, "keys that the server still knows are not renewed")
        job.cancel()
        client.close()
        second.close()
    }

    /** Then the proxy answers message_1, with a 5.04 of its own. */
    @Test
    fun observingForGoodOutlastsAnAbsenceOfTheServerBehindAProxy() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val peers = Peers.create(crypto)
        val first = serveWithEdhoc(network, peers, "before")
        val gateway = Gateway.start(backgroundScope, network, testScheduler.timeSource, "$uri")
        val security = PeerSecurity()
        val client = client(network, security) { proxy = gateway.uri }
        runEdhoc(client, uri, peers.initiatorConfig(), security)
        val states = Channel<String>(Channel.UNLIMITED)
        val job = backgroundScope.launch {
            client.keepObserving(state, 5.minutes) { renewKeys(client, uri, peers.initiatorConfig(), security) }
                .collect { states.send(it.payloadAsText()) }
        }
        assertEquals("before", states.receive())
        first.close()
        delay(20.minutes)
        val second = serveWithEdhoc(network, peers, "after")
        assertEquals("after", withTimeout(10.minutes) { states.receive() })
        job.cancel()
        client.close()
        second.close()
    }

    /** All clients of a proxy are one to the server, and come back at once when it does. */
    @Test
    fun observingForGoodOutlastsAServerThatIsBusy() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val peers = Peers.create(crypto)
        val server = serveWithEdhoc(network, peers, maxPendingSessionsPerPeer = 1)
        val gateway = Gateway.start(backgroundScope, network, testScheduler.timeSource, "$uri")
        val other = client(network) { proxy = gateway.uri }
        val initiator = EdhocInitiator(peers.initiatorConfig(), crypto)
        val resource = CoapUri.parse("$uri${EdhocOverCoap.WELL_KNOWN_PATH}")
        val pending = other.request(EdhocOverCoap.message1Request(resource, initiator.createMessage1()))
        assertEquals(CoapCode.CHANGED, pending.code)

        val security = PeerSecurity()
        val client = client(network, security) { proxy = gateway.uri }
        val observation = async {
            client.keepObserving(state, 60.seconds) { renewKeys(client, uri, peers.initiatorConfig(), security) }
                .first { it.isSuccess }
        }
        assertEquals("on", withTimeout(10.minutes) { observation.await() }.payloadAsText())
        client.close()
        other.close()
        server.close()
    }

    /** Then it answers the next block of a long message_3 with a 4.08, as it never saw the ones before it. */
    @Test
    fun observingForGoodOutlastsARestartBetweenTwoBlocksOfAHandshake() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val peers = Peers.create(crypto)
        var server = serveWithEdhoc(network, peers, "before")
        val restarted = CompletableDeferred<Unit>()
        network.filter = { datagram ->
            if (datagram.bytes[1] == CoapCode.CONTINUE.value.toByte()) restarted.complete(Unit)
            true
        }
        backgroundScope.launch {
            restarted.await()
            server.close()
            server = serveWithEdhoc(network, peers, "after")
        }
        network.conditions = LinkConditions(latency = 100.milliseconds)
        val security = PeerSecurity()
        val client = client(network, security) { preferredBlockSize = 64 }
        val observation = async {
            client.keepObserving(state, 60.seconds) { renewKeys(client, uri, peers.initiatorConfig(), security) }
                .first { it.isSuccess }
        }
        assertEquals("after", withTimeout(10.minutes) { observation.await() }.payloadAsText())
        assertTrue(restarted.isCompleted)
        client.close()
        server.close()
    }

    @Test
    fun observingForGoodEndsWhenTheServerRefusesTheClient() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val peers = Peers.create(crypto)
        val server = serveWithEdhoc(network, peers, credentialResolver = resolver)
        val security = PeerSecurity()
        val client = client(network, security)
        val observation = client.keepObserving(state, 60.seconds) {
            renewKeys(client, uri, peers.initiatorConfig(), security)
        }
        withTimeout(60.seconds) { assertFailsWith<EdhocException> { observation.collect {} } }
        client.close()
        server.close()
    }

    @Test
    fun aRevokedClientWithAPreSharedKeyIsToldAndForgotten() = runTest {
        suspend fun context(senderId: Byte, recipientId: Byte) = SecurityContext.derive(
            SecurityContextParameters(
                masterSecret = ByteArray(16) { 7 },
                senderId = byteArrayOf(senderId),
                recipientId = byteArrayOf(recipientId),
            ),
            crypto,
            EphemeralSequenceNumberStore(),
        )
        val context = context(senderId = 1, recipientId = 0)
        contexts.add(context)
        val network = InMemoryNetwork(backgroundScope)
        val server = serve(network, config)
        val client = client(network, OscoreClient(context(senderId = 0, recipientId = 1)))
        val anybody = client(network)
        assertEquals(CoapCode.UNAUTHORIZED, anybody.get(state).code, "without a key there is no identity to look up")

        val observed = async { client.observe(state).toList().map { it.code } }
        delay(1.seconds)
        val revocation = async { revoke(context.identity as OscoreIdentity, context, server) }
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.FORBIDDEN), observed.await())
        assertEquals(CoapCode.FORBIDDEN, client.get(state).code)
        revocation.await()
        assertNull(contexts.find(context.recipientId, context.idContext))
        assertEquals(Reason.UNVERIFIED_RESPONSE, assertFailsWith<CoapException> { client.get(state) }.reason)
        client.close()
        anybody.close()
        server.close()
    }

    @Test
    fun aRevokedCredentialOpensNothingAndGetsNoNewKeys() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val peers = Peers.create(crypto)
        trusted += peers.client.credential
        val server = serveWithEdhoc(network, peers, credentialResolver = resolver, access = onlyTrusted)
        val security = PeerSecurity()
        val client = client(network, security)
        runEdhoc(client, uri, peers.initiatorConfig(), security)

        val observed = async { client.observe(state).toList().map { it.code } }
        delay(1.seconds)
        revoke(peers.client.credential, server)
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.FORBIDDEN), observed.await())
        assertEquals(CoapCode.FORBIDDEN, client.get(state).code)
        assertFailsWith<EdhocException> { runEdhoc(client, uri, peers.initiatorConfig(), security) }
        val anybody = client(network)
        assertEquals(CoapCode.UNAUTHORIZED, anybody.get(state).code)
        client.close()
        anybody.close()
        server.close()
    }

    /** Devices with tokens of one issuer: one may read the valve, until its token expires, and the other may not. */
    @Test
    fun clientsWithATokenAreKnownByTheirIssuer() = runTest {
        val start = Instant.parse("2026-12-25T02:00:00Z")
        val clock = object : Clock {
            override fun now(): Instant = start + testScheduler.currentTime.milliseconds
        }
        fun keyOf(pair: KeyPair) = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, pair.publicKey)
        val issuer = crypto.generateKeyPair(KeyType.ED25519)
        val peers = Peers.create(crypto)
        suspend fun device(name: String): EdhocInitiatorConfig {
            val keys = crypto.generateKeyPair(KeyType.ED25519)
            val claims = CwtClaimsSet(
                name, keyOf(keys), "fleet.example", listOf("gateway.example"), start + 1.hours, issuedAt = start,
            )
            val token = Cwt.sign(claims, issuer.privateKey, crypto).encode()
            val credential = AuthenticationCredential.cwt(token)
            val local = LocalCredential.signature(credential, CredentialIdentifier.Kcwt(token), keys.privateKey)
            return Peers.of(local, peers.server, crypto).initiatorConfig()
        }
        val validator = TrustedIssuers(
            crypto, listOf(CwtIssuer("fleet.example", keyOf(issuer))), "gateway.example",
            ExpectedSubject { it.subject.orEmpty().startsWith("device-") }, clock,
        )
        val responder = peers.responderConfig(
            credentialResolver = TrustedCredentials(crypto, emptyList(), cwtValidator = validator),
        )
        val network = InMemoryNetwork(backgroundScope)
        val server = tokenServer(network.attach(address), backgroundScope, responder, setOf("device-17"), clock)
        val valve = "coap://192.0.2.1:5683/valve"

        val security = PeerSecurity()
        val operator = client(network, security)
        runEdhoc(operator, uri, device("device-17"), security)
        assertEquals("open", operator.get(valve).payloadAsText())
        val security18 = PeerSecurity()
        val other = client(network, security18)
        runEdhoc(other, uri, device("device-18"), security18)
        assertEquals(CoapCode.FORBIDDEN, other.get(valve).code)
        val stranger = PeerSecurity()
        assertFailsWith<EdhocException> {
            runEdhoc(client(network, stranger), uri, device("somebody"), stranger)
        }

        delay(1.hours)
        assertEquals(Reason.UNVERIFIED_RESPONSE, assertFailsWith<CoapException> { operator.get(valve) }.reason)
        operator.close()
        other.close()
        server.close()
    }
}
