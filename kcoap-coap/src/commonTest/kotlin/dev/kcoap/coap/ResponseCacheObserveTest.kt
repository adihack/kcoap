package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** RFC 7641 §3.3.1: a stored response is fresh only while no newer notification has come. */
class ResponseCacheObserveTest {
    /** Version n as [size] bytes of n, each response good for an hour. */
    private class Versioned(private val size: Int, private val hasETag: Boolean = false) : ObservableResource("r") {
        var version = 1
        var isGone = false

        override suspend fun handleGet(context: RequestContext): CoapResponse = if (isGone) {
            CoapResponse(CoapCode.NOT_FOUND)
        } else {
            CoapResponse.content(ByteArray(size) { version.toByte() }).withOptions {
                maxAge(3600)
                if (hasETag) etag(byteArrayOf(version.toByte()))
            }
        }

        fun change() {
            version++
            notifyObservers()
        }
    }

    private class Setup(val fixture: StackFixture, val server: CoapServer, val client: CoapClient) {
        val uri = fixture.uri(server, "/r")
        val asked: Int get() = fixture.sentBy(client.endpoint).count { it.isRequest && it.options.observe == null }

        suspend fun version(): Int = client.get(uri).payload.first().toInt()
    }

    private suspend fun TestScope.setup(resource: Versioned, isQBlock: Boolean = false): Setup {
        val fixture = StackFixture(this)
        val serverConfig = CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = isQBlock))
        val server = fixture.server(serverConfig) { add(resource) }
        val client = fixture.client(
            CoapClientConfig {
                responseCache = ResponseCacheConfig()
                if (isQBlock) qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED)
            },
        )
        return Setup(fixture, server, client)
    }

    private fun aGetOnANotificationGetsThatStateOrANewerOne(size: Int, isQBlock: Boolean, hasETag: Boolean) = runTest {
        val resource = Versioned(size, hasETag)
        val setup = setup(resource, isQBlock)
        setup.version()
        assertEquals(1, setup.version())
        val seen = mutableListOf<Pair<Int, Int>>()

        val job = launch { setup.client.observe(setup.uri).collect { seen += it.payload.first().toInt() to setup.version() } }
        repeat(4) {
            delay(5.seconds)
            resource.change()
        }
        delay(5.seconds)
        job.cancel()

        assertEquals(listOf(1, 2, 3, 4, 5), seen.map { it.first })
        for ((notified, got) in seen) assertTrue(got >= notified, "got $got on the notification of $notified")
        val before = setup.asked
        assertEquals(5, setup.version())
        assertEquals(before, setup.asked, "what the last GET brought is kept again")
    }

    @Test
    fun aGetOnASmallNotificationIsNeverOlder() = aGetOnANotificationGetsThatStateOrANewerOne(10, isQBlock = false, hasETag = false)

    @Test
    fun aGetOnALargeNotificationIsNeverOlder() = aGetOnANotificationGetsThatStateOrANewerOne(3000, isQBlock = false, hasETag = true)

    @Test
    fun aGetOnAQBlockNotificationIsNeverOlder() = aGetOnANotificationGetsThatStateOrANewerOne(3000, isQBlock = true, hasETag = false)

    @Test
    fun aNotificationWhoseBodyFailsCountsToo() = runTest {
        for (isQBlock in listOf(false, true)) {
            val resource = Versioned(3000)
            val setup = setup(resource, isQBlock)
            val seen = mutableListOf<Int>()
            val job = launch { setup.client.observe(setup.uri).collect { seen += it.payload.first().toInt() } }
            delay(5.seconds)
            setup.version()
            val asked = setup.asked
            setup.version()
            assertEquals(asked, setup.asked, "kept")

            // Only the first block of each notification gets through, and no request for the others.
            val client = setup.fixture.address(setup.client.endpoint)
            var isBroken = true
            setup.fixture.network.filter = { datagram ->
                val message = UdpMessageCodec.decode(datagram.bytes)
                val number = message.options.qBlock2?.number ?: message.options.block2?.number ?: 0L
                !isBroken || number == 0L && !(datagram.from == client && message.isRequest)
            }
            resource.change()
            delay(1.seconds)
            assertEquals(listOf(1), seen, "the body is not whole")
            isBroken = false

            assertEquals(2, setup.version(), "Q-Block: $isQBlock")
            job.cancel()
        }
    }

    @Test
    fun theEndOfAnObservationCountsToo() = runTest {
        val resource = Versioned(10)
        val setup = setup(resource)
        setup.version()
        var isOver = false
        val codes = mutableListOf<CoapCode>()
        launch {
            setup.client.observe(setup.uri).collect { codes += it.code }
            isOver = true
        }
        delay(1.seconds)
        setup.version()
        val asked = setup.asked
        setup.version()
        assertEquals(asked, setup.asked, "kept")

        resource.isGone = true
        resource.change()
        delay(1.seconds)

        assertTrue(isOver)
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.NOT_FOUND), codes)
        assertEquals(CoapCode.NOT_FOUND, setup.client.get(setup.uri).code)
    }

    @Test
    fun aRegistrationAlwaysGoesToTheServer() = runTest {
        val resource = Versioned(10)
        val setup = setup(resource)
        setup.version()

        val job = launch { setup.client.observe(setup.uri).collect {} }
        delay(1.seconds)

        assertEquals(1, resource.observerCount)
        job.cancel()
    }
}
