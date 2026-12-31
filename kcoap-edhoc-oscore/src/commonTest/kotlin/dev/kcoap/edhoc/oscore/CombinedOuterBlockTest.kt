package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.UnawareProxy
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.testkit.InMemoryNetwork
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/** The EDHOC + OSCORE request and Block-wise transfers on the path (RFC 9668 §3.2.2, §3.3.2; ADR 0022). */
class CombinedOuterBlockTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())

    private fun body(size: Int) = ByteArray(size) { (it % 251).toByte() }

    /**
     * RFC 9668 §3.3.2 step 0: "If a Block option is present in the request, then process the Outer Block options according
     * to [RFC7959] until all blocks of the request have been received". A proxy cuts the combined request into blocks of
     * 64 bytes, so message_3 comes in two of them, and the ciphertext in the rest.
     */
    @Test
    fun rfc9668Section3_3_2AFragmentedCombinedRequestIsPutTogetherBeforeMessage3IsRead() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        lateinit var proxy: UnawareProxy
        val stack = edhocStack(
            crypto, peers = Peers.withThumbprints(crypto), udp = network,
            via = { server ->
                UnawareProxy.start(backgroundScope, network, testScheduler.timeSource, server).also { proxy = it }.uri
            },
        )
        val protection = stack.startCombined()

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body(600)).code)

        assertContentEquals(body(600), stack.stored.single())
        assertEquals(1, stack.contexts.added, "one session")
        assertEquals(0, stack.continuations().size, "message_3 did not go alone")
        assertFalse(protection.isMessage3Pending())
        val blocks = proxy.serverSide.filter { it.isRequest && it.options.edhoc }.distinctBy { it.messageId }
        assertTrue(blocks.size > 10, "${blocks.size} blocks")
        assertTrue(blocks.all { it.options.oscore != null && it.payloadSize <= 64 })
        assertEquals(blocks.indices.map { it.toLong() }, blocks.map { it.options.block1?.number })

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText(), "and the context works on")
        stack.close()
    }

    /**
     * RFC 9668 §3.2.2 step 3.1: "If the size of COMB_PAYLOAD exceeds MAX_UNFRAGMENTED_SIZE ..., the client MUST stop
     * processing the request and MUST abandon the Block-wise transfer. Then, the client can continue by switching to the
     * sequential workflow". The datagram has room for both, the client's setting has not.
     */
    @Test
    fun rfc9668Section3_2_2ACombinedPayloadOverMaxUnfragmentedSizeGoesInTheSequentialWorkflow() = runTest {
        val peers = Peers.withThumbprints(crypto)
        val stack = edhocStack(crypto, peers = peers, clientLimits = { maxUnfragmentedSize = 352 })
        val protection = stack.startCombined()

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body(600)).code)

        assertContentEquals(body(600), stack.stored.single())
        assertTrue(stack.sent.none { it.options.edhoc }, "no combined request")
        assertEquals(1, stack.continuations().size, "message_3 went alone")
        assertFalse(protection.isMessage3Pending())
        assertTrue(stack.sent.filter { it.options.oscore != null }.all { it.payloadSize <= 352 })
        stack.close()
    }

    /** The other side of the boundary: with room for both in MAX_UNFRAGMENTED_SIZE, they go together. */
    @Test
    fun rfc9668Section3_2_2ACombinedPayloadWithinMaxUnfragmentedSizeGoesAtOnce() = runTest {
        val peers = Peers.withThumbprints(crypto)
        val stack = edhocStack(crypto, peers = peers, clientLimits = { maxUnfragmentedSize = 480 })
        stack.startCombined()

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body(600)).code)

        assertEquals(1, stack.requests().count { it.options.edhoc })
        assertEquals(0, stack.continuations().size)
        assertTrue(stack.sent.filter { it.options.oscore != null }.all { it.payloadSize <= 480 })
        stack.close()
    }
}
