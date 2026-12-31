package dev.kcoap.edhoc.oscore

import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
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
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Suite -24 through [EdhocClientHandshake.runCombined]: its message_3 holds an ML-DSA-44 signature of 2420 bytes and
 * fits no datagram, so it always takes the sequential flow (RFC 9668 §3.2.2 step 3.1).
 */
class PostQuantumCombinedFlowTest {
    private val crypto = InstantCrypto(PostQuantumCryptoBackend(classical = DefaultCryptoBackend()))

    private suspend fun credential(subject: String, kid: Byte): LocalCredential {
        val keys = crypto.generateKeyPair(KeyType.ML_DSA_44)
        val algorithm = SignatureAlgorithm.ML_DSA_44.coseId
        val key = CoseKey(CoseKeyType.AKP, null, keys.publicKey, kid = byteArrayOf(kid), algorithm = algorithm)
        return LocalCredential(
            AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
            CredentialIdentifier.KeyId(byteArrayOf(kid)),
            keys.privateKey,
            AuthenticationKind.SIGNATURE,
        )
    }

    @Test
    fun suiteMinus24CompletesOverALossyNetwork() = runTest {
        val client = credential("client", 0x0c)
        val server = credential("server", 0x05)
        val network = InMemoryNetwork(backgroundScope, Random(5))
        network.conditions = LinkConditions(lossRate = 0.1, duplicationRate = 0.1, latency = 20.milliseconds)
        val peers = Peers.of(client, server, crypto)
        val stack = edhocStack(crypto, InMemoryLink.Datagrams(network), peers) { _, contexts ->
            EdhocServer(responder(crypto, server, client), crypto, contexts, timeSource = testScheduler.timeSource)
        }
        val protection = stack.startCombined(initiator(crypto, client, server))
        val body = ByteArray(3_000) { it.toByte() }

        stack.client.put(stack.uri("/firmware"), body)

        assertTrue(stack.stored.single().contentEquals(body))
        assertEquals(1, stack.contexts.added)
        assertEquals(false, protection.isMessage3Pending())
        assertTrue(stack.sent.none { it.options.edhoc })
        stack.close()
    }

    /** A round trip of 1.8 s, of which message_3 takes three: longer than the timeout of the request after it. */
    @Test
    fun suiteMinus24CompletesOverASlowLinkWithAShortRequestTimeout() = runTest {
        val client = credential("client", 0x0c)
        val server = credential("server", 0x05)
        val network = InMemoryNetwork(backgroundScope, Random(5))
        network.conditions = LinkConditions(latency = 900.milliseconds)
        val peers = Peers.of(client, server, crypto)
        val link = InMemoryLink.Datagrams(network)
        val stack = edhocStack(crypto, link, peers, requestTimeout = 5.seconds) { _, contexts ->
            EdhocServer(responder(crypto, server, client), crypto, contexts, timeSource = testScheduler.timeSource)
        }
        val protection = stack.startCombined(initiator(crypto, client, server))

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

        assertEquals(false, protection.isMessage3Pending())
        // Those without a payload ask for the later blocks of message_2.
        assertEquals(1, stack.continuations().count { it.payloadSize > 0 }, "message_3 was sent once")
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    private fun initiator(crypto: CryptoBackend, client: LocalCredential, server: LocalCredential) =
        EdhocInitiatorConfig(
            method = EdhocMethod.SIGNATURE_SIGNATURE,
            cipherSuites = listOf(CipherSuite.SUITE_PQC_1),
            credentials = listOf(client),
            credentialResolver = TrustedCredentials(crypto, listOf(server.credential)),
        )

    private fun responder(crypto: CryptoBackend, server: LocalCredential, client: LocalCredential) =
        EdhocResponderConfig(
            methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
            cipherSuites = listOf(CipherSuite.SUITE_PQC_1),
            credentials = listOf(server),
            credentialResolver = TrustedCredentials(crypto, listOf(client.credential)),
        )
}
