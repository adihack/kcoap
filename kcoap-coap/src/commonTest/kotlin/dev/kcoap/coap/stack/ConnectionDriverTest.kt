package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

/** What the endpoint relies on whenever it looks at a connection, also just before or after something happens to it. */
class ConnectionDriverTest {
    /** Notes until when the peer asked to be left alone, as [onClosed] finds it: the endpoint then frees the slot. */
    private class Owner(test: TestScope) : ConnectionOwner {
        private val start = test.testScheduler.timeSource.markNow()
        val holdOffs = mutableListOf<Duration?>()

        /** What [onClosed] waits for before the slot is free. */
        var gate: Job = Job().apply { complete() }

        override fun now(): Duration = start.elapsedNow()

        override val clockCheck = ClockCheck(LoggerFactory.Global.logger("test"))

        override fun ensureOpen() = Unit

        override suspend fun onRequest(driver: ConnectionDriver, message: CoapMessage, sequence: Long) = Unit

        override suspend fun onResponse(driver: ConnectionDriver, message: CoapMessage) = Unit

        override suspend fun onClosed(driver: ConnectionDriver, reason: String) {
            holdOffs += driver.holdOffUntil
            gate.join()
            driver.retired.complete(Unit)
        }

        override suspend fun onGone(driver: ConnectionDriver) = Unit

        override fun onEvent(event: EndpointEvent) = Unit
    }

    /** A connection that is open, to a peer whose signals the test makes up. */
    private class Fixture(private val test: TestScope) {
        val owner = Owner(test)
        private lateinit var connection: InMemoryByteStream
        lateinit var driver: ConnectionDriver

        suspend fun open(): Fixture {
            val connections = InMemoryConnections()
            connections.listen(5683)
            connection = assertIs<InMemoryByteStream>(connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683)))
            val config = CoapEndpointConfig { timeSource = test.testScheduler.timeSource }
            driver = ConnectionDriver(connection, isInitiator = true, owner, test.backgroundScope, config)
            driver.start()
            driver.startReading()
            return this
        }

        fun receive(signal: Signal) {
            connection.inject(ReliableMessageCodec.Tcp.encode(signal.toMessage()))
            test.runCurrent()
        }
    }

    private suspend fun TestScope.fixture() = Fixture(this).open()

    /**
     * A request finds a connection that is not usable yet, and waits for it. The CSM of the peer may come before it
     * does: then the connection is ready, and the request must not wait for its end.
     */
    @Test
    fun waitingForAConnectionEndsWhenItIsReadyAlsoIfItAlreadyIs() = runTest {
        val f = fixture()
        val before = async { f.driver.awaitSettled() }
        runCurrent()
        assertFalse(before.isCompleted)

        f.receive(Signal.Csm(null, blockWiseTransfer = true))
        assertTrue(before.isCompleted)

        assertTrue(f.driver.isUsable)
        val after = async { f.driver.awaitSettled() }
        runCurrent()
        assertTrue(after.isCompleted)
    }

    /** One that is released is of no use to a new request, which waits until the owner is done with it. */
    @Test
    fun waitingForAReleasedConnectionEndsWhenItsSlotIsFree() = runTest {
        val f = fixture()
        val gate = Job().also { f.owner.gate = it }
        f.receive(Signal.Csm(null, blockWiseTransfer = true))
        f.receive(Signal.Release())
        val waiting = async { f.driver.awaitSettled() }
        runCurrent()
        assertFalse(waiting.isCompleted)

        gate.complete()
        runCurrent()
        assertTrue(waiting.isCompleted)
    }

    /** RFC 8323 §5.5: who frees the slot of the peer finds its Hold-Off, or the next request would connect at once. */
    @Test
    fun rfc8323Section5_5TheHoldOffIsKnownWhenTheConnectionCloses() = runTest {
        val f = fixture()
        f.receive(Signal.Csm(null, blockWiseTransfer = true))
        assertNull(f.driver.holdOffUntil)

        f.receive(Signal.Release(holdOff = 60.seconds))

        assertEquals(listOf<Duration?>(f.owner.now() + 60.seconds), f.owner.holdOffs)
    }

    /** RFC 8323 §5.5: while a request of its own keeps the connection open, the peer may send another Release. */
    @Test
    fun aSecondReleaseKeepsTheHoldOffOfTheFirst() = runTest {
        val f = fixture()
        f.receive(Signal.Csm(null, blockWiseTransfer = true))
        f.driver.send(CoapMessage.request(CoapCode.GET) { token = byteArrayOf(1) })

        f.receive(Signal.Release(holdOff = 60.seconds))
        val holdOff = f.driver.holdOffUntil
        assertEquals(f.owner.now() + 60.seconds, holdOff)

        f.receive(Signal.Release())
        assertEquals(holdOff, f.driver.holdOffUntil)

        f.receive(Signal.Release(holdOff = 90.seconds))
        assertEquals(f.owner.now() + 90.seconds, f.driver.holdOffUntil)
    }
}
