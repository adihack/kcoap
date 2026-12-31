package dev.kcoap.coap.server

import dev.kcoap.coap.StackFixture
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

/** The shares of the messages that the clients of a proxy cause ([ProxyMessages]). `ProxyLimitsTest` has the rest. */
class ProxyMessagesTest {
    private fun origin(index: Int) = Endpoint.Udp("10.20.${index / 250}.${index % 250 + 1}", 5683)

    /**
     * Asking many servers does not have the proxy forget how much a client asked one: it would get a new share of the
     * Message IDs for that one, and all clients without a verified address are one client here.
     */
    @Test
    fun askingManyServersGivesNoNewShare() = runTest {
        val stack = StackFixture(this)
        val few = stack.endpointConfig().toBuilder().apply { maxReservedMessageIdsPerPeer = 40 }.build()
        val messages = ProxyMessages(stack.endpoint(few), sharesUnverified = true)
        val forged = ProxyClient.of(Endpoint.Udp("203.0.113.1", 5000), isUnverified = true)
        repeat(10) { messages.count(forged, origin(0)) }
        assertNotNull(messages.waitOf(forged, origin(0)))
        for (index in 1..5000) messages.count(forged, origin(index))
        assertNotNull(messages.waitOf(forged, origin(0)))
        assertNull(messages.waitOf(forged, origin(5000)))
        val client = ProxyClient.of(Endpoint.Udp("198.51.100.1", 5000), isUnverified = false)
        assertNull(messages.waitOf(client, origin(0)))
    }
}
