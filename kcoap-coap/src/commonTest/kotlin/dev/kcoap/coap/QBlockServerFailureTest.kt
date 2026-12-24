package dev.kcoap.coap

import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest

/** What the Q-Block server (RFC 9177) leaves behind when something it needs fails in the middle of a body: nothing. */
class QBlockServerFailureTest {
    private object Alice : SecurityIdentity {
        override val description: String get() = "alice"
    }

    /** Message security that marks messages with an empty OSCORE option, and fails on the response [failAt] says. */
    private class FailingSecurity(private val failure: () -> Exception) : ServerMessageSecurity {
        /** How many more responses it protects, or null for all. */
        var failAt: Int? = null

        override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
            if (request.options.oscore == null) return null
            return object : UnprotectedRequest {
                override val message = request.toBuilder().options { remove(CoapOptions.OSCORE.number) }.build()
                override val identity: SecurityIdentity get() = Alice

                override suspend fun protectResponse(response: CoapMessage): CoapMessage {
                    failAt?.let { left -> if (left == 0) throw failure() else failAt = left - 1 }
                    return response
                }
            }
        }
    }

    private class Counter : ObservableResource("counter") {
        var version = 0
        var failures = 0
        var stored: ByteArray? = null
        override val notificationType: CoapMessageType get() = CoapMessageType.NON
        override val isObservable: Boolean get() = if (failures-- > 0) error("the application's own code") else true

        override suspend fun handleGet(context: RequestContext) = CoapResponse.content(ByteArray(3000) { (it + version).toByte() })

        override suspend fun handlePut(context: RequestContext): CoapResponse {
            stored = context.payload
            return CoapResponse.changed()
        }

        fun change() {
            version++
            notifyObservers()
        }
    }

    private fun request(peer: QBlockPeer, code: CoapCode, body: ByteArray = ByteArray(0), options: OptionSet.Builder.() -> Unit) =
        CoapMessage.request(code) {
            type = CoapMessageType.NON
            token = peer.token()
            payload = body
            options {
                uriPath("counter")
                options()
            }
        }

    @Test
    fun aNotificationBlockThatCannotBeProtectedStopsItsBodyAndRemovesTheObserver() = runTest {
        val failures = listOf<() -> Exception>(
            { CoapException("The sequence number store is full", CoapException.Reason.SECURITY) },
            { IllegalStateException("The disk is full") },
        )
        for (failure in failures) for (failAt in listOf(0, 7)) {
            val fixture = StackFixture(this)
            val security = FailingSecurity(failure)
            val config = CoapServerConfig(
                security = security,
                amplification = AmplificationPolicy.OFF,
                qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true),
                defaultAccess = AccessPolicy.Public,
            )
            val counter = Counter()
            val server = fixture.server(config) { add(counter) }
            val peer = QBlockPeer.of(fixture, server)
            suspend fun register() = peer.send(
                request(peer, CoapCode.GET) {
                    oscore(ByteArray(0))
                    observe(0)
                    qBlock2(BlockOption(0, true, 2))
                },
            )
            register()
            assertEquals(47, peer.drain(5.seconds).size, "the registration's body")
            assertEquals(1, counter.observerCount)

            security.failAt = failAt
            counter.change()
            val sent = peer.drain(1.seconds)
            assertEquals(failAt, sent.size, "the blocks before the failure")

            val removed = fixture.events.filterIsInstance<ObserverRemoved>().single()
            assertEquals(ObserverRemoved.Reason.FAILED, removed.reason)
            assertEquals("notification failed: ${failure().message}", removed.detail)
            assertEquals(0, counter.observerCount)
            assertEquals(0, server.qBlock.state().sendingBodies, "${server.qBlock.state()}")
            assertTrue(peer.drain(10.seconds).isEmpty(), "nothing more of the body goes out")

            // The lease of the failed body is given back, or this would wait for it.
            security.failAt = null
            register()
            assertEquals(10, peer.drain().size, "the first set of the next body")
            server.close()
        }
    }

    @Test
    fun rfc9177Section4_3AnUploadWhoseAnswerFailedRunsAgainWhenItIsRepeated() = runTest {
        val fixture = StackFixture(this)
        val config = CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))
        val counter = Counter()
        val server = fixture.server(config) { add(counter) }
        val peer = QBlockPeer.of(fixture, server)
        val body = ByteArray(300) { it.toByte() }
        suspend fun upload(): CoapMessage {
            repeat(5) { num ->
                val end = minOf(body.size, 64 * (num + 1))
                peer.send(
                    request(peer, CoapCode.PUT, body.copyOfRange(64 * num, end)) {
                        requestTag(byteArrayOf(1))
                        size1(body.size.toLong())
                        qBlock1(BlockOption(num.toLong(), end < body.size, 2))
                    },
                )
            }
            return peer.drain().last()
        }
        counter.failures = 1
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, upload().code)
        assertTrue(server.qBlock.state().isEmpty, "${server.qBlock.state()}")

        assertEquals(CoapCode.CHANGED, upload().code, "not taken for copies of a completed body")
        assertContentEquals(body, counter.stored)
    }

    @Test
    fun rfc7252Section5_4_1ANonConfirmableRequestWithAnUnreadableQBlockOptionGetsAReset() = runTest {
        val fixture = StackFixture(this)
        val config = CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))
        val server = fixture.server(config) { add(Counter()) }
        val peer = QBlockPeer.of(fixture, server)
        val options = listOf<OptionSet.Builder.() -> Unit>(
            { add(CoapOption(CoapOptions.Q_BLOCK2.number, ByteArray(4) { 1 })) },
            { repeat(2) { add(CoapOption(CoapOptions.Q_BLOCK1.number, byteArrayOf(0x02))) } },
        )
        for (invalid in options) {
            val request = peer.send(request(peer, CoapCode.GET, options = invalid))
            val answer = assertNotNull(peer.next())
            assertEquals(CoapMessageType.RST, answer.type)
            assertEquals(request.messageId, answer.messageId)

            peer.send(request(peer, CoapCode.GET, options = invalid).toBuilder().apply { type = CoapMessageType.CON }.build())
            assertEquals(CoapCode.BAD_OPTION, assertNotNull(peer.next()).code)
        }
        delay(1.seconds)
        assertEquals(2, fixture.events.count { it is EndpointEvent.MessageRejected })
        assertTrue(server.qBlock.state().isEmpty)
    }
}
