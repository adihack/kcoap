package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * Q-Block (RFC 9177) on a server with message security and a resource that is open to all: what anyone sends there,
 * also from forged addresses, takes no room from verified clients.
 */
class QBlockSharesTest {
    private class Setup(val fixture: StackFixture, val server: CoapServer, val client: CoapClient) {
        /** The sizes of the bodies that verified clients uploaded, and how many bodies strangers did. */
        val stored = mutableListOf<Int>()
        var strangers = 0
        private var messageId = 0x4000

        /** Block 0 of a body of [size] bytes for [path], in a datagram that has [source] as its sender. */
        suspend fun send(source: Endpoint, path: String, tag: Int, size: Long, isProtected: Boolean = false) {
            val block = CoapMessage.request(CoapCode.POST) {
                type = CoapMessageType.NON
                messageId = this@Setup.messageId++
                payload = ByteArray(16)
                options {
                    uriPath(path)
                    requestTag(byteArrayOf(tag.toByte()))
                    size1(size)
                    qBlock1(BlockOption(0, size > 16, 0))
                }
            }
            val message = if (isProtected) Toy.seal(block, CoapCode.POST, byteArrayOf(1)) else block
            val to = fixture.address(server.endpoint)
            fixture.network.spoof(source as Endpoint.Udp, to, UdpMessageCodec.encode(message))
        }
    }

    private suspend fun TestScope.setup(): Setup {
        val fixture = StackFixture(this)
        lateinit var setup: Setup
        val qBlock = QBlockServerConfig(
            isEnabled = true, withMessageSecurity = true, maxPartialBodies = CAPACITY, maxCachedBodies = CAPACITY,
        )
        val server = fixture.server(CoapServerConfig(security = ServerSide(), qBlock = qBlock)) {
            resource("open") {
                access = AccessPolicy.Public
                post {
                    setup.strangers++
                    CoapResponse.changed()
                }
            }
            resource("jobs") {
                post {
                    setup.stored += payload.size
                    CoapResponse.changed()
                }
            }
        }
        val client = fixture.client(
            CoapClientConfig {
                security = ClientSide()
                this.qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
            },
        )
        return Setup(fixture, server, client).also { setup = it }
    }

    private fun address(index: Int) = Endpoint.Udp("10.0.0.$index", 40_000)

    @Test
    fun uploadsOfStrangersRefuseNoneOfAVerifiedClient() = runTest {
        val setup = setup()
        repeat(CAPACITY + 1) { setup.send(address(it), "open", tag = 1, size = 32) }
        delay(100.milliseconds)
        assertEquals(CAPACITY, setup.server.stats().qBlock1Bodies, "the flood is bounded")

        val response = setup.client.post(setup.fixture.uri(setup.server, "/jobs"), ByteArray(5000))

        assertEquals(CoapCode.CHANGED, response.code)
        assertEquals(listOf(5000), setup.stored)
    }

    /** `maxBodiesPerPeer` counts by address, and that of a client is no secret. */
    @Test
    fun uploadsFromTheForgedAddressOfAVerifiedClientRefuseNoneOfItsOwn() = runTest {
        val setup = setup()
        val address = setup.fixture.address(setup.client.endpoint)
        repeat(CAPACITY) { setup.send(address, "open", tag = it, size = 32) }
        delay(100.milliseconds)

        val response = setup.client.post(setup.fixture.uri(setup.server, "/jobs"), ByteArray(5000))

        assertEquals(CoapCode.CHANGED, response.code)
    }

    /**
     * RFC 9177 §4.3: a client that did not get the final response sends a block of the body again, which gets it. The
     * handler of a POST must not run for that, whatever strangers uploaded in between.
     */
    @Test
    fun uploadsOfStrangersMakeNoPostOfAVerifiedClientRunTwice() = runTest {
        val setup = setup()
        setup.send(address(100), "jobs", tag = 1, size = 16, isProtected = true)
        delay(100.milliseconds)
        repeat(CAPACITY) { setup.send(address(it), "open", tag = 1, size = 16) }
        delay(100.milliseconds)
        assertEquals(CAPACITY, setup.strangers)

        setup.send(address(100), "jobs", tag = 1, size = 16, isProtected = true)
        delay(100.milliseconds)

        assertEquals(listOf(16), setup.stored)
    }

    private companion object {
        const val CAPACITY = 4
    }
}
