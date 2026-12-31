package dev.kcoap.edhoc.oscore

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.toCbor
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.common.toHex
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
import dev.kcoap.crypto.x509.TestIssuer
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.ConnectionIdentifierProvider
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.edhoc.EdhocResponder
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.LocalCredential
import dev.kcoap.edhoc.TrustedCredentials
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** An OSCORE context of a peer ends with the credential that the peer proved in EDHOC. */
class ExpiringContextsTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val start = Instant.parse("2026-12-25T02:00:00Z")

    private class SettableClock(var now: Instant) : Clock {
        override fun now(): Instant = now
    }

    /** The virtual time of this test. */
    private fun TestScope.clock() = object : Clock {
        override fun now(): Instant = start + testScheduler.currentTime.milliseconds
    }

    private fun keyOf(pair: KeyPair, kid: Byte? = null) =
        CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, pair.publicKey, kid = kid?.let { byteArrayOf(it) })

    private suspend fun ccs(expirationTime: Instant?): LocalCredential {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val claims = CwtClaimsSet("client", keyOf(pair, 0x0c), expirationTime = expirationTime)
        val identifier = CredentialIdentifier.KeyId(byteArrayOf(0x0c))
        return LocalCredential.signature(AuthenticationCredential.ccs(claims), identifier, pair.privateKey)
    }

    /** The context that a server gets from a handshake with [client], under the Recipient ID [ownId]. */
    private suspend fun contextOf(client: LocalCredential, ownId: Int = 1): SecurityContext {
        val peers = Peers.of(client, Peers.create(crypto).server, crypto)
        fun id(value: Int) = ConnectionIdentifierProvider.fixed(ConnectionIdentifier.ofInt(value))
        val initiator = EdhocInitiator(peers.initiatorConfig(connectionIdentifiers = id(-1)), crypto)
        val responder = EdhocResponder(peers.responderConfig().withConnectionIdentifiers(id(ownId)), crypto)
        responder.processMessage1(initiator.createMessage1())
        initiator.processMessage2(responder.createMessage2())
        return responder.processMessage3(initiator.createMessage3().bytes).oscoreContext(crypto)
    }

    /** RFC 8392 §3.1.4: a token is not accepted "on or after" its expiration time. */
    @Test
    fun rfc8392Section3_1_4AContextEndsWithTheClaimsOfItsPeer() = runTest {
        for (tolerance in listOf(Duration.ZERO, 5.minutes)) {
            val clock = SettableClock(start)
            val storage = InMemoryContextRepository()
            val contexts = ExpiringContexts(storage, clock, tolerance)
            val context = contextOf(ccs(start + 1.hours))
            assertTrue(contexts.addIfAbsent(context))
            clock.now = start + 1.hours + tolerance - 1.milliseconds
            assertSame(context, contexts.find(context.recipientId, null))
            clock.now += 1.milliseconds
            assertNull(contexts.find(context.recipientId, null))
            // It is gone, and not only hidden.
            assertNull(storage.find(context.recipientId, null))
            assertFalse(contexts.remove(context))
        }
    }

    /** RFC 5280 §4.1.2.5: a certificate is valid "through" its notAfter. */
    @Test
    fun rfc5280Section4_1_2_5AContextEndsAfterTheCertificateOfItsPeer() = runTest {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val certificate = TestIssuer.root(crypto, "Root").issue("client", pair)
        val credential = AuthenticationCredential.x509(certificate)
        val identifier = CredentialIdentifier.X509Chain(listOf(certificate))
        val context = contextOf(LocalCredential.signature(credential, identifier, pair.privateKey))
        val notAfter = credential.certificate!!.notAfter
        for (tolerance in listOf(Duration.ZERO, 5.minutes)) {
            val clock = SettableClock(notAfter + tolerance)
            val contexts = ExpiringContexts(InMemoryContextRepository(), clock, tolerance)
            assertTrue(contexts.addIfAbsent(context))
            assertSame(context, contexts.find(context.recipientId, null))
            clock.now += 1.milliseconds
            assertNull(contexts.find(context.recipientId, null))
        }
    }

    /** One without an end, one that nobody but the application knows, and one put in with `add`. */
    @Test
    fun otherContextsAreLeftAlone() = runTest {
        val clock = SettableClock(start)
        val contexts = ExpiringContexts(InMemoryContextRepository(), clock)
        val endless = contextOf(ccs(expirationTime = null))
        val provisioned = SecurityContext.derive(
            SecurityContextParameters(ByteArray(16) { 1 }, senderId = byteArrayOf(9), recipientId = byteArrayOf(8)),
            crypto, EphemeralSequenceNumberStore(),
        )
        assertTrue(contexts.addIfAbsent(endless))
        contexts.add(provisioned)
        val late = contextOf(ccs(start + 1.hours), ownId = 2)
        contexts.add(late)
        clock.now = Instant.DISTANT_FUTURE
        assertSame(endless, contexts.find(endless.recipientId, null))
        assertSame(provisioned, contexts.find(provisioned.recipientId, null))
        assertNull(contexts.find(late.recipientId, null))
        assertTrue(contexts.remove(endless))
        for (tolerance in listOf((-1).seconds, Duration.INFINITE)) {
            assertFailsWith<IllegalArgumentException> { ExpiringContexts(contexts, clock, tolerance) }
        }
    }

    /** On a client: when the repository refuses the context of a new protection, the one before stays, with its own. */
    @Test
    fun aProtectionWhoseContextIsRefusedIsNotInstalled() = runTest {
        val clock = SettableClock(start)
        val storage = InMemoryContextRepository()
        val security = PeerSecurity(contexts = ClientContexts(ExpiringContexts(storage, clock)))
        val peer = Endpoint.Udp("192.0.2.1", 5683)
        val request = CoapMessage.request(CoapCode.GET) { options { uriPath("lights") } }
        val late = OscoreClient(contextOf(ccs(start + 1.hours)))
        clock.now += 1.hours
        assertFailsWith<EdhocException> { security.install(peer, late) }
        assertFalse(security.isProtected(peer))

        val context = contextOf(ccs(expirationTime = null), ownId = 2)
        val installed = OscoreClient(context)
        security.install(peer, installed)
        assertFailsWith<EdhocException> { security.install(peer, late) }
        assertSame(installed.cacheScope(request, peer), security.cacheScope(request, peer))
        assertSame(context, storage.find(context.recipientId, null))
    }

    /** The handshake does not check the times of a pinned credential, so it is here that one which is over fails. */
    @Test
    fun aCredentialThatHasExpiredFailsTheHandshake() = runTest {
        val client = ccs(start)
        val repository = ExpiringContexts(InMemoryContextRepository(), clock())
        val refused = assertFailsWith<EdhocException> { repository.addIfAbsent(contextOf(client)) }
        assertTrue("has expired" in refused.message!!, refused.message)

        val peers = Peers.of(client, Peers.create(crypto).server, crypto)
        val stack = edhocStack(crypto, peers = peers, repository = repository)
        val failure = assertFailsWith<EdhocPeerErrorException> { stack.handshake().run() }
        // Not "Connection identifier in use", nor a 5.00, after which a client might try again.
        assertEquals("Authentication failed", failure.error.diagnostic)
        assertEquals(0, stack.contexts.added)
        stack.close()
    }

    /** An issuer, and a server with a pinned credential of its own that trusts the devices of that issuer. */
    private inner class Fleet(private val issuer: KeyPair, private val device: KeyPair, private val peers: Peers) {
        /** What the device sends: a token of its issuer until [expirationTime], always with the same key. */
        suspend fun device(expirationTime: Instant): EdhocInitiatorConfig = deviceWith(token(expirationTime))

        suspend fun token(expirationTime: Instant): ByteArray {
            val claims = CwtClaimsSet(
                "device-17", keyOf(device), "fleet.example", listOf("gateway.example"), expirationTime,
                issuedAt = start,
            )
            return Cwt.sign(claims, issuer.privateKey, crypto).encode()
        }

        fun deviceWith(token: ByteArray): EdhocInitiatorConfig {
            val credential = LocalCredential.signature(
                AuthenticationCredential.cwt(token), CredentialIdentifier.Kcwt(token), device.privateKey,
            )
            return Peers.of(credential, peers.server, crypto).initiatorConfig()
        }

        fun gateway(clock: Clock): EdhocResponderConfig = peers.responderConfig(
            credentialResolver = TrustedCredentials(
                crypto, emptyList(),
                cwtValidator = TrustedIssuers(
                    crypto, listOf(CwtIssuer("fleet.example", keyOf(issuer))), "gateway.example",
                    ExpectedSubject.named("device-17"), clock,
                ),
            ),
        )
    }

    private suspend fun fleet() = Fleet(
        crypto.generateKeyPair(KeyType.ED25519), crypto.generateKeyPair(KeyType.ED25519), Peers.create(crypto),
    )

    private class Alarm : ObservableResource("alarm") {
        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("quiet")
    }

    /** From the first request to the last, over the whole stack: requests, observations and the next handshake. */
    @Test
    fun aDeviceComesBackWithANewToken() = runTest {
        val clock = clock()
        val fleet = fleet()
        val stack = edhocStack(
            crypto, repository = ExpiringContexts(InMemoryContextRepository(), clock),
            edhoc = { _, contexts -> EdhocServer(fleet.gateway(clock), crypto, contexts) },
        )
        val alarm = Alarm()
        stack.server.add(alarm)
        val first = fleet.device(start + 1.hours)
        stack.startCombined(first)
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        backgroundScope.launch { stack.client.observe(stack.uri("/alarm")).collect {} }
        delay(59.minutes)
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        assertEquals(1, alarm.observerCount)

        delay(1.minutes)
        // The observation of a resource that does not change ends when somebody asks.
        assertEquals(1, alarm.observerCount)
        stack.server.recheckObservations()
        delay(1.seconds)
        assertEquals(0, alarm.observerCount)
        assertFailsWith<Exception> { stack.client.get(stack.uri("/lights")) }
        val refused = assertFailsWith<EdhocPeerErrorException> { stack.handshake(first).run() }
        assertEquals("Authentication failed", refused.error.diagnostic)

        stack.startCombined(fleet.device(start + 2.hours))
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        stack.close()
    }

    /** A renewed token is another credential, so what is the same about a device is for the application to say. */
    @Test
    fun aRenewedTokenReplacesTheContextOfTheOldOne() = runTest {
        val clock = clock()
        for (isBySubject in listOf(true, false)) {
            val fleet = fleet()
            val established = mutableListOf<SecurityContext>()
            val stack = edhocStack(
                crypto, repository = ExpiringContexts(InMemoryContextRepository(), clock),
                edhoc = { _, contexts ->
                    val record = EdhocSessionListener { _, context -> established += context }
                    val listener = if (isBySubject) {
                        OneContextPerCredential(contexts, { it.verifiedClaims?.subject ?: it }, record)
                    } else {
                        OneContextPerCredential(contexts, next = record)
                    }
                    EdhocServer(fleet.gateway(clock), crypto, contexts, listener = listener)
                },
            )
            val alarm = Alarm()
            stack.server.add(alarm)
            for (days in 1..3) {
                stack.startCombined(fleet.device(clock.now() + 24.hours * days))
                assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
                backgroundScope.launch { stack.client.observe(stack.uri("/alarm")).collect {} }
                delay(1.seconds)
            }
            stack.server.recheckObservations()
            delay(1.seconds)
            val inUse = established.count { stack.contexts.find(it.recipientId, it.idContext) === it }
            assertEquals(if (isBySubject) 1 else 3, inUse)
            assertEquals(if (isBySubject) 1 else 3, alarm.observerCount)
            stack.close()
        }
    }

    /**
     * Whoever has a token can add to its unprotected headers, and has other bytes that verify as well. That is no other
     * client, also when `clientOf` answers with the credential because the token lacks the claim it goes by.
     */
    @Test
    fun aTokenWithAnotherHeaderIsOfTheSameClient() = runTest {
        fun id(value: Int) = ConnectionIdentifierProvider.fixed(ConnectionIdentifier.ofInt(value))
        val clientsOf = listOf<(AuthenticationCredential) -> Any>({ it }, { it.verifiedClaims?.cwtId?.toHex() ?: it })
        for (clientOf in clientsOf) {
            val fleet = fleet()
            val storage = InMemoryContextRepository()
            val listener = OneContextPerCredential(storage, clientOf)
            val message = Cbor.decode(Cwt.untagged(fleet.token(start + 1.hours))) as CborArray
            val contexts = List(5) { index ->
                val header = CborMap((1000 + index).toCbor() to index.toCbor())
                val token = CborArray(message.items.toMutableList().also { it[1] = header }).encode()
                // Not a random C_I, which could be the C_R below: the two have to differ (RFC 9528 §3.3.3).
                val initiator = EdhocInitiator(fleet.deviceWith(token).withConnectionIdentifiers(id(-1)), crypto)
                val responder = EdhocResponder(fleet.gateway(clock()).withConnectionIdentifiers(id(index)), crypto)
                responder.processMessage1(initiator.createMessage1())
                initiator.processMessage2(responder.createMessage2())
                val session = responder.processMessage3(initiator.createMessage3().bytes)
                session.oscoreContext(crypto).also {
                    storage.add(it)
                    listener.onEstablished(session, it)
                }
            }
            assertEquals(listOf(contexts.last()), contexts.filter { storage.find(it.recipientId, null) === it })
            assertEquals(1, listener.size())
        }
    }
}
