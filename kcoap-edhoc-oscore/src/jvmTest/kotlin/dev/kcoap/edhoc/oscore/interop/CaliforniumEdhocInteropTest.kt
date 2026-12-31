package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.edhoc.AuthenticationKind
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.edhoc.EdhocRole
import dev.kcoap.edhoc.oscore.EdhocClientHandshake
import dev.kcoap.edhoc.oscore.EdhocIdentity
import dev.kcoap.oscore.OscoreClient
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * EDHOC over CoAP (RFC 9528 Appendix A.2), the EDHOC + OSCORE request (RFC 9668) and OSCORE with the derived context
 * against Eclipse Californium, in both roles, over real UDP ([Californium]). It has what aiocoap's EDHOC lacks: every
 * method with the cipher suites 0 to 3, signatures and static Diffie-Hellman mixed, certificates, and the EDHOC error
 * messages with the negotiation of the suite.
 *
 * What Californium does otherwise than the RFCs say is pinned by the `upstreamCalifornium…` tests. Skipped when Docker
 * or the image is missing.
 */
internal class CaliforniumEdhocInteropTest : ForeignPeerTest(Californium.IMAGE) {
    private val suites = listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_1, CipherSuite.SUITE_2, CipherSuite.SUITE_3)

    /** What each side is and trusts in a session of [method] with [suite]. */
    private class Pair(
        val method: EdhocMethod,
        val suite: CipherSuite,
        val kcoap: PeerIdentity,
        val californium: PeerIdentity,
    ) {
        override fun toString(): String = "method ${method.value}, suite ${suite.value}, ${kcoap.local.identifier}"
    }

    // ---------------------------------------------------------------- kcoap as client and Initiator

    @Test
    fun rfc9668CombinedRequestAsClientWithEveryMethodAndSuite() = runBlocking<Unit> {
        forEachMethodAndSuite(EdhocRole.INITIATOR) { pair -> combinedRequestAsClient(pair) }
    }

    @Test
    fun rfc9668CombinedRequestAsClientThenOscoreWithTheDerivedContext() = runBlocking<Unit> {
        val pair = pair(EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_2, EdhocRole.INITIATOR)
        val (client, server) = combinedRequestAsClient(pair)
        withTimeout(60.seconds) { exchangeEverything(client, server, "hello from californium") }
        val requests = requests()
        assertEquals(EDHOC_PATH, requests[0].options.path)
        assertTrue(requests[1].options.edhoc && requests[1].options.oscore != null, "${requests[1]}")
        assertTrue(requests.drop(2).none { it.options.edhoc || it.options.path == EDHOC_PATH })
    }

    @Test
    fun rfc9528AppendixA2SequentialFlowAsClient() = runBlocking<Unit> {
        for (message4 in listOf(false, true)) {
            val pair = pair(EdhocMethod.SIGNATURE_STATIC_DH, CipherSuite.SUITE_0, EdhocRole.INITIATOR)
            val server = startCalifornium(pair, message4 = message4)
            val (client, security) = newClient()
            withTimeout(60.seconds) {
                val handshake = handshake(client, server, pair)
                val session = handshake.run(expectMessage4 = message4)
                security.protect(client, server, OscoreClient(session.oscore))
                val hello = client.read("$server/hello")
                assertEquals("2.05 Content hello from californium", hello, "message_4: $message4")
            }
        }
        assertTrue(requests().none { it.options.edhoc })
    }

    /** ID_CRED_x of a certificate by thumbprint and by value, and of a CCS by value (RFC 9528 §3.5.3). */
    @Test
    fun rfc9528Section3_5_3CredentialFormsAsClient() = runBlocking<Unit> {
        forEachCredentialForm(EdhocRole.INITIATOR) { pair -> combinedRequestAsClient(pair) }
    }

    /**
     * CRED_x is a CWT, by `kcwt` and by `kid` (RFC 9528 §3.5.2, §3.5.3), on both sides. kcoap knows the issuer and
     * validates the token; Californium is given kcoap's beforehand.
     */
    @Test
    fun rfc9528Section3_5_3CwtCredentialsAsClient() = runBlocking<Unit> {
        forEachTokenForm(EdhocRole.INITIATOR) { pair -> combinedRequestAsClient(pair) }
    }

    // ---------------------------------------------------------------- kcoap as server and Responder

    @Test
    fun rfc9668CombinedRequestAsServerWithEveryMethodAndSuite() = runBlocking<Unit> {
        forEachMethodAndSuite(EdhocRole.RESPONDER) { pair -> combinedRequestAsServer(pair) }
    }

    @Test
    fun rfc9668CombinedRequestAsServerThenOscoreWithTheDerivedContext() = runBlocking<Unit> {
        val pair = pair(EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_2, EdhocRole.RESPONDER)
        val (device, base) = startDevice(pair)
        val run = Californium.client(conf, base, config(pair), "GET lights", "GET firmware", "PUT firmware @3000")
        val (lights, download, upload) = run.results
        assertEquals("on", lights.text, run.log)
        assertContentEquals(UdpDevice.firmware, download.payload)
        assertEquals("2.04", upload.code)
        assertContentEquals(PeerRun.BIG, device.uploads.single())
        val identity = assertIs<EdhocIdentity>(device.lights.single().identity)
        assertEquals(pair.californium.credential, identity.peerCredential)
        val arrivals = device.security.arrivals.map { it.arrived }
        assertEquals(1, arrivals.count { it.options.path == EDHOC_PATH })
        assertEquals(listOf(1), arrivals.indices.filter { arrivals[it].options.edhoc })
    }

    @Test
    fun rfc9528AppendixA2SequentialFlowAsServer() = runBlocking<Unit> {
        for (message4 in listOf(false, true)) {
            val pair = pair(EdhocMethod.STATIC_DH_SIGNATURE, CipherSuite.SUITE_0, EdhocRole.RESPONDER)
            val (device, base) = startDevice(pair, sendMessage4 = message4)
            val run = Californium.client(conf, base, config(pair, usesCombinedRequest = false, message4), "GET lights")
            assertEquals("on", run.results.single().text, "message_4: $message4\n${run.log}")
            assertFalse(device.security.arrivals.any { it.arrived.options.edhoc })
        }
    }

    @Test
    fun rfc9528Section3_5_3CredentialFormsAsServer() = runBlocking<Unit> {
        forEachCredentialForm(EdhocRole.RESPONDER) { pair -> combinedRequestAsServer(pair) }
    }

    @Test
    fun rfc9528Section3_5_3CwtCredentialsAsServer() = runBlocking<Unit> {
        forEachTokenForm(EdhocRole.RESPONDER) { pair -> combinedRequestAsServer(pair) }
    }

    /** kcoap offers suite 0 first, Californium has suite 2 only and says so (RFC 9528 §6.3.1), and suite 2 it is. */
    @Test
    fun rfc9528Section6_3SuiteNegotiationAsClient() = runBlocking<Unit> {
        val pair = pair(EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_2, EdhocRole.INITIATOR)
        val inSuite0 =
            identity("kcoap", byteArrayOf(0x0d), AuthenticationKind.STATIC_DH, CipherSuite.SUITE_0, isX509 = false)
        val server = startCalifornium(pair)
        val (client, security) = newClient()
        withTimeout(30.seconds) {
            val offered = listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_2)
            val own = listOf(inSuite0, pair.kcoap)
            val handshake = handshake(client, server, own, listOf(pair.californium), pair.method, offered)
            val (session, protection) = handshake.runCombined()
            assertEquals(CipherSuite.SUITE_2, session.edhoc.cipherSuite)
            security.protect(client, server, protection)
            assertEquals("2.05 Content hello from californium", client.read("$server/hello"))
        }
        assertEquals(2, requests().count { it.options.path == EDHOC_PATH }, "message_1, once for each suite")
    }

    /** The same with Californium, which offers suite 3 first, and learns from kcoap that it has suite 2 only. */
    @Test
    fun rfc9528Section6_3SuiteNegotiationAsServer() = runBlocking<Unit> {
        val pair = pair(EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_2, EdhocRole.RESPONDER)
        val (device, base) = startDevice(pair)
        // Both on P-256, since Californium needs a credential for each suite it offers.
        val suites = listOf(CipherSuite.SUITE_3, CipherSuite.SUITE_2)
        val offers = Californium.config(pair.method, suites, pair.californium, pair.kcoap)
        val run = Californium.client(conf, base, offers, "GET lights")
        assertEquals("2.05 [on]", "${run.results.single()}", run.log)
        assertEquals(CipherSuite.SUITE_2, device.established.single().cipherSuite)
        assertEquals(2, device.security.arrivals.count { it.arrived.options.path == EDHOC_PATH })
    }

    /** A client Californium does not know gets an EDHOC error message (RFC 9528 §6, Appendix A.2.3), which kcoap reports. */
    @Test
    fun rfc9528Section6ErrorOfTheServerAsClient() = runBlocking<Unit> {
        val pair = pair(EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_2, EdhocRole.INITIATOR)
        val stranger = stranger()
        val server = startCalifornium(pair)
        val (client, _) = newClient()
        withTimeout(30.seconds) {
            val handshake =
                handshake(client, server, listOf(stranger), listOf(pair.californium), pair.method, listOf(pair.suite))
            val failure = assertFailsWith<EdhocPeerErrorException> { handshake.run() }
            assertEquals(EdhocError.UNSPECIFIED_ERROR, failure.errorCode)
        }
    }

    /** A Californium client that kcoap does not know is refused, and nothing is served. */
    @Test
    fun aClientThatKcoapDoesNotKnowIsRefused() = runBlocking<Unit> {
        val pair = pair(EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_2, EdhocRole.RESPONDER)
        val (device, base) = startDevice(pair)
        val stranger = stranger()
        val config = Californium.config(pair.method, listOf(pair.suite), stranger, pair.kcoap)
        val run = Californium.client(conf, base, config, "GET lights")
        assertFalse(run.results.single().code?.startsWith("2.") == true, "$run")
        assertTrue(device.lights.isEmpty() && device.established.isEmpty())
    }

    /**
     * Pins Californium at `fbc0c39`: its client gives the application the first notification of an observation under
     * OSCORE and no other. By RFC 8613 §4.1.3.5.2 the Inner Observe value of a notification MUST be empty, and the client
     * orders by Partial IV; Californium lets the empty inner value, which reads as 0, override the outer one
     * (`OptionJuggle.merge`) and orders by it, so every later notification looks stale. Its own server puts a number
     * into the Inner Observe, which hides that; with aiocoap's server, which follows the RFC, it fails the same way. When
     * Californium orders by Partial IV, this test fails: then observe in
     * [rfc9668CombinedRequestAsServerThenOscoreWithTheDerivedContext].
     */
    @Test
    fun upstreamCaliforniumClientDropsNotificationsWhoseInnerObserveIsEmpty() = runBlocking<Unit> {
        val pair = pair(EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_2, EdhocRole.RESPONDER)
        val (_, base) = startDevice(pair)
        val run = Californium.client(conf, base, config(pair), "GET hello", "OBSERVE state 3")
        val end = run.results.last().error.orEmpty()
        assertContains(end, "no notification within 3 s after 1 responses", message = "$run")
    }

    // ---------------------------------------------------------------- set-up

    /** Runs [session] for every method with every suite, all of them also when some fail, and fails with those. */
    private suspend fun forEachMethodAndSuite(role: EdhocRole, session: suspend (Pair) -> Unit) {
        val pairs = suites.flatMap { suite -> EdhocMethod.entries.map { method -> pair(method, suite, role) } }
        assertEquals(emptyMap(), failures(pairs, session))
    }

    private suspend fun forEachCredentialForm(role: EdhocRole, session: suspend (Pair) -> Unit) {
        val pairs = listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_2).flatMap { suite ->
            EdhocMethod.entries.flatMap { method ->
                val certificates = pair(method, suite, role, isX509 = true)
                val claims = pair(method, suite, role)
                listOf(certificates, certificates.byValue(), claims.byValue())
            }
        }
        assertEquals(emptyMap(), failures(pairs, session))
    }

    private suspend fun forEachTokenForm(role: EdhocRole, session: suspend (Pair) -> Unit) {
        val issuer = crypto.generateKeyPair(KeyType.P256)
        val pairs = listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_2).flatMap { suite ->
            EdhocMethod.entries.flatMap { method ->
                val tokens = pair(method, suite, role, issuer = issuer)
                listOf(tokens, tokens.byValue())
            }
        }
        assertEquals(emptyMap(), failures(pairs, session))
    }

    private fun Pair.byValue() = Pair(method, suite, kcoap.byValue, californium.byValue)

    private suspend fun failures(pairs: List<Pair>, session: suspend (Pair) -> Unit): Map<String, String> = buildMap {
        for (pair in pairs) {
            try {
                session(pair)
            } catch (e: Exception) {
                put("$pair", "$e")
            } catch (e: AssertionError) {
                put("$pair", "$e")
            } finally {
                closeEverything()
            }
        }
    }

    /** Fresh identities for a session in which kcoap has [role]. */
    private suspend fun pair(
        method: EdhocMethod,
        suite: CipherSuite,
        role: EdhocRole,
        isX509: Boolean = false,
        issuer: KeyPair? = null,
    ): Pair {
        val other = if (role == EdhocRole.INITIATOR) EdhocRole.RESPONDER else EdhocRole.INITIATOR
        val kcoap = identity("kcoap", byteArrayOf(0x0c), method.authenticationOf(role), suite, isX509, issuer)
        val californium =
            identity("californium", byteArrayOf(0x05), method.authenticationOf(other), suite, isX509, issuer)
        return Pair(method, suite, kcoap, californium)
    }

    private fun handshake(client: CoapClient, server: String, pair: Pair): EdhocClientHandshake =
        handshake(client, server, listOf(pair.kcoap), listOf(pair.californium), pair.method, listOf(pair.suite))

    /** A credential that the other side does not know, for the method and suite of the tests that use it. */
    private suspend fun stranger(): PeerIdentity =
        identity("stranger", byteArrayOf(0x07), AuthenticationKind.STATIC_DH, CipherSuite.SUITE_2, isX509 = false)

    private suspend fun identity(
        name: String,
        kid: ByteArray,
        kind: AuthenticationKind,
        suite: CipherSuite,
        isX509: Boolean,
        issuer: KeyPair? = null,
    ): PeerIdentity {
        val type = when {
            suite.value >= 2 -> KeyType.P256
            kind == AuthenticationKind.SIGNATURE -> KeyType.ED25519
            else -> KeyType.X25519
        }
        return PeerIdentity.create(crypto, name, kid, kind, type, isX509, issuer)
    }

    private fun config(pair: Pair, usesCombinedRequest: Boolean = true, message4: Boolean = false) =
        Californium.config(pair.method, listOf(pair.suite), pair.californium, pair.kcoap, usesCombinedRequest, message4)

    private suspend fun startCalifornium(pair: Pair, message4: Boolean = false): String {
        val port = Container.freePort()
        closeAfterTest(Californium.startServer(conf, port, config(pair, message4 = message4)), "californium-$port")
        return "coap://127.0.0.1:$port"
    }

    private suspend fun startDevice(pair: Pair, sendMessage4: Boolean = false) =
        startDevice(listOf(pair.kcoap), listOf(pair.californium), setOf(pair.method), listOf(pair.suite), sendMessage4)

    /** message_3 with the first request, as RFC 9668 has it: kcoap's client against a new Californium server. */
    private suspend fun combinedRequestAsClient(pair: Pair): kotlin.Pair<CoapClient, String> {
        val server = startCalifornium(pair)
        val (client, security) = newClient()
        withTimeout(30.seconds) {
            val handshake = handshake(client, server, pair)
            val (session, protection) = handshake.runCombined()
            security.protect(client, server, protection)
            assertEquals(pair.californium.credential, session.edhoc.peerCredential)
            assertEquals(pair.californium.local.identifier, session.edhoc.peerCredentialIdentifier)
            assertEquals(pair.californium.issuer != null, session.edhoc.peerCredential.verifiedClaims != null)
            assertEquals("2.05 Content hello from californium", client.read("$server/hello"))
            assertFalse(protection.isMessage3Pending())
        }
        return client to server
    }

    /** The same with Californium's client against a new kcoap server. */
    private suspend fun combinedRequestAsServer(pair: Pair) {
        val (device, base) = startDevice(pair)
        val run = Californium.client(conf, base, config(pair), "GET lights", "GET hello")
        assertEquals(listOf("on", "device"), run.results.map { if (it.error == null) it.text else it.error }, run.log)
        val identity = assertIs<EdhocIdentity>(device.lights.single().identity)
        assertEquals(pair.californium.credential, identity.peerCredential)
        assertEquals(pair.californium.local.identifier, identity.peerCredentialIdentifier)
        assertEquals(pair.californium.issuer != null, identity.peerCredential.verifiedClaims != null)
        val arrivals = device.security.arrivals
        assertEquals(listOf(1), arrivals.indices.filter { arrivals[it].arrived.options.edhoc })
    }
}
