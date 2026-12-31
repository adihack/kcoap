package dev.kcoap.coap

import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * A notification takes its time: the handler reads a sensor, the security layer protects the message. Meanwhile its
 * observation may be replaced by a new registration on the same token (RFC 7641 §3.3.1, §4.1) or end. Then it must not go
 * out: it would be the newest message with an older state, and the client would believe it (§4.5).
 */
class OvertakenNotificationTest {
    /** Version [version] of a state, whose next read takes [slowRead]. */
    private class Sensor(private val size: Int = 1) : ObservableResource("sensor") {
        var version = 0
        var slowRead = Duration.ZERO
        var failsAfterSlowRead = false

        override val notificationType: CoapMessageType get() = CoapMessageType.CON

        override suspend fun handleGet(context: RequestContext): CoapResponse {
            val read = version
            val wait = slowRead
            slowRead = Duration.ZERO
            delay(wait)
            if (failsAfterSlowRead && wait > Duration.ZERO) return CoapResponse(CoapCode.GATEWAY_TIMEOUT)
            return CoapResponse.content("$read".repeat(size))
        }

        fun change() {
            version++
            notifyObservers()
        }
    }

    private class Setup(val sensor: Sensor, val server: CoapServer, val peer: QBlockPeer) {
        val token = peer.token()

        /** A Confirmable GET, sealed by [Toy] if [isSealed]. */
        suspend fun send(
            observe: Long?,
            block: Long? = null,
            isSealed: Boolean = false,
            token: ByteArray = this.token,
        ) {
            val request = CoapMessage.request(CoapCode.GET) {
                type = CoapMessageType.CON
                this.token = token
                options {
                    uriPath("sensor")
                    observe?.let { observe(it) }
                    block?.let { block2(BlockOption(it, false, 6)) }
                }
            }
            peer.send(if (isSealed) Toy.seal(request, CoapCode.FETCH, byteArrayOf(1)) else request)
        }

        /** The responses that come until none has for [quiet], each acknowledged. */
        suspend fun received(quiet: Duration = 10.seconds): List<CoapMessage> {
            val responses = mutableListOf<CoapMessage>()
            while (true) {
                val message = peer.next(quiet) ?: return responses
                if (message.type == CoapMessageType.CON) peer.acknowledge(message)
                if (!message.isEmpty) responses += message
            }
        }
    }

    private suspend fun TestScope.setup(sensor: Sensor = Sensor(), security: ServerMessageSecurity? = null): Setup {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(security = security)) { add(sensor) }
        return Setup(sensor, server, QBlockPeer.of(fixture, server))
    }

    /** Registers, and has the handler of the first notification read version 1 and take 5 seconds, 2 of which pass. */
    private suspend fun Setup.registerAndChange() {
        send(observe = 0)
        assertEquals(listOf("0"), received(1.seconds).map { it.payloadAsText().take(1) })
        sensor.slowRead = 5.seconds
        sensor.change()
        delay(1.seconds)
        sensor.change()
        delay(1.seconds)
    }

    @Test
    fun rfc7641Section4_5ANewRegistrationKeepsTheLastWord() = runTest {
        val setup = setup()
        setup.registerAndChange()
        setup.send(observe = 0)

        assertEquals(listOf("2"), setup.received().map { it.payloadAsText() }, "nothing older after it")
        assertEquals(1, setup.sensor.observerCount)
        setup.sensor.change()
        assertEquals(listOf("3"), setup.received().map { it.payloadAsText() })
    }

    @Test
    fun rfc7641Section3_2AFailureOfTheOldNotificationDoesNotEndTheNewObservation() = runTest {
        val setup = setup(Sensor().apply { failsAfterSlowRead = true })
        setup.registerAndChange()
        setup.send(observe = 0)

        assertEquals(listOf(CoapCode.CONTENT), setup.received().map { it.code }, "no error that ends the observation")
        assertEquals(1, setup.sensor.observerCount)
    }

    @Test
    fun rfc7959Section2_6TheBlocksOfTheNewRepresentationStay() = runTest {
        val setup = setup(Sensor(size = 3000))
        setup.registerAndChange()
        setup.send(observe = 0)
        delay(5.seconds)
        val first = setup.received().single()

        setup.send(observe = null, block = 1, token = setup.peer.token())
        val second = setup.received().single()

        assertEquals("2", first.payloadAsText().take(1))
        assertEquals("2", second.payloadAsText().take(1))
        assertContentEquals(first.options.etags.single(), second.options.etags.single())
    }

    @Test
    fun rfc7641Section3_6NothingComesAfterADeregistration() = runTest {
        val setup = setup()
        setup.registerAndChange()
        setup.send(observe = 1)

        val answer = setup.received().single()
        assertEquals("2", answer.payloadAsText())
        assertEquals(null, answer.options.observe)
        assertEquals(0, setup.sensor.observerCount)
    }

    @Test
    fun nothingComesAfterTheServerWasClosed() = runTest {
        val setup = setup()
        setup.registerAndChange()
        setup.server.close()

        assertEquals(emptyList(), setup.received())
    }

    /** Protects as [Toy] does, and takes [protection] for the next message. */
    private class SlowSecurity : ServerMessageSecurity {
        private val inner = ServerSide()
        var protection = Duration.ZERO

        override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
            val unprotected = inner.unprotectRequest(request, peer) ?: return null
            return object : UnprotectedRequest by unprotected {
                override val identity: SecurityIdentity get() = unprotected.identity

                override suspend fun protectResponse(response: CoapMessage): CoapMessage {
                    val wait = protection
                    protection = Duration.ZERO
                    val sealed = unprotected.protectResponse(response)
                    delay(wait)
                    return sealed
                }
            }
        }
    }

    @Test
    fun aNotificationOvertakenWhileItIsProtectedStaysHereToo() = runTest {
        for (code in listOf(CoapCode.CONTENT, CoapCode.GATEWAY_TIMEOUT)) {
            val security = SlowSecurity()
            val sensor = Sensor()
            val setup = setup(sensor, security)
            setup.send(observe = 0, isSealed = true)
            assertNotNull(setup.received(1.seconds).single())
            security.protection = 5.seconds
            if (code != CoapCode.CONTENT) {
                sensor.failsAfterSlowRead = true
                sensor.slowRead = 0.1.seconds
            }
            sensor.change()
            delay(1.seconds)
            sensor.version++
            setup.send(observe = 0, isSealed = true)

            assertEquals(listOf("2"), setup.received().map { Toy.open(it).payloadAsText() }, "$code")
            assertEquals(1, sensor.observerCount, "$code")
            assertEquals(Duration.ZERO, security.protection, "$code: the notification was protected")
        }
    }
}
