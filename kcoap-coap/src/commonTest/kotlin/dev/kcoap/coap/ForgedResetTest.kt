package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.QBlockCapabilities.Capability
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * A Reset is outside message security, so whoever saw a Message ID can send one (ADR 0008). To a Q-Block request it
 * would say that the server did not process it (RFC 7252 §5.4.1), while the server runs its handler.
 */
class ForgedResetTest {
    private class Setup(val fixture: StackFixture, val client: CoapClient, val peer: Endpoint.Udp, val uri: String) {
        /** The method of each request the handler ran for. */
        val handled = mutableListOf<CoapCode>()

        suspend fun known(): Capability? = checkNotNull(client.qBlock).support.known(peer, isProtected = true)

        /** The inner requests of the client, first copies only. */
        fun requests(): List<CoapMessage> =
            fixture.sentBy(client.endpoint).filter { it.isRequest }.distinctBy { it.messageId }.map(Toy::open)
    }

    private fun CoapMessage.hasQBlock(): Boolean = options.qBlock1 != null || options.qBlock2 != null

    /**
     * A Reset comes 20 ms after the protected request number [target] of the client, which is lost if [losesTarget]. The
     * handler takes 100 ms.
     */
    private suspend fun TestScope.setup(mode: QBlockMode, target: Int, losesTarget: Boolean = false): Setup {
        val fixture = StackFixture(this)
        val client = fixture.client(
            CoapClientConfig {
                security = ClientSide()
                qBlock = QBlockClientConfig(mode, withMessageSecurity = true)
            },
        )
        lateinit var setup: Setup
        val config = CoapServerConfig(
            security = ServerSide(),
            qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true),
        )
        val server = fixture.server(config) {
            resource("dispense") {
                suspend fun run(method: CoapCode): CoapResponse {
                    setup.handled += method
                    delay(100.milliseconds)
                    return CoapResponse.changed()
                }
                post { run(CoapCode.POST) }
                patch { run(CoapCode.PATCH) }
                put { run(CoapCode.PUT) }
            }
        }
        val peer = fixture.address(server.endpoint)
        setup = Setup(fixture, client, peer, fixture.uri(server, "/dispense"))
        val address = fixture.address(client.endpoint)
        var requests = 0
        fixture.network.filter = { datagram ->
            val message = UdpMessageCodec.decode(datagram.bytes)
            val isTarget = datagram.from == address && message.isRequest && ++requests == target
            if (isTarget) {
                backgroundScope.launch {
                    delay(20.milliseconds)
                    val reset = CoapMessage.empty(CoapMessageType.RST, message.messageId)
                    fixture.network.spoof(peer, address, UdpMessageCodec.encode(reset))
                }
            }
            !(isTarget && losesTarget)
        }
        return setup
    }

    private suspend fun Setup.request(method: CoapCode, isConfirmable: Boolean, size: Int = 8): CoapResponse =
        client.request(method, CoapUri.parse(uri)) {
            payload = ByteArray(size)
            contentFormat(ContentFormat.OCTET_STREAM)
            this.isConfirmable = isConfirmable
        }

    @Test
    fun adr0008ARequestThatMustNotRunTwiceEndsWithTheReset() = runTest {
        for (method in listOf(CoapCode.POST, CoapCode.PATCH)) {
            for (mode in listOf(QBlockMode.ASSUME_SUPPORTED, QBlockMode.PROBE)) {
                for ((isConfirmable, size) in listOf(true to 8, false to 8, false to 3000)) {
                    val name = "$method, $mode, confirmable: $isConfirmable, $size bytes"
                    val setup = setup(mode, target = if (mode == QBlockMode.PROBE) 2 else 1)

                    val failure = assertFailsWith<CoapException>(name) { setup.request(method, isConfirmable, size) }
                    delay(10.seconds)

                    assertEquals(CoapException.Reason.RESET, failure.reason, name)
                    assertEquals(listOf(method), setup.handled, name)
                    assertEquals(0, setup.client.endpoint.exchangeCount(), name)
                    assertEquals(0, setup.client.endpoint.leaseCount(), name)
                }
            }
        }
    }

    @Test
    fun rfc7252Section5_1ARequestThatMayRunTwiceIsSentAgainWithRfc7959() = runTest {
        val setup = setup(QBlockMode.ASSUME_SUPPORTED, target = 1)

        assertEquals(CoapCode.CHANGED, setup.request(CoapCode.PUT, isConfirmable = false).code)

        assertEquals(listOf(CoapCode.PUT, CoapCode.PUT), setup.handled)
        assertEquals(listOf(true, false), setup.requests().map { it.hasQBlock() })
    }

    @Test
    fun adr0008AResetTurnsQBlockOffForAMinuteAtMost() = runTest {
        val setup = setup(QBlockMode.ASSUME_SUPPORTED, target = 1)

        assertFailsWith<CoapException> { setup.request(CoapCode.POST, isConfirmable = false) }
        assertEquals(Capability.UNKNOWN, setup.known())
        setup.request(CoapCode.POST, isConfirmable = false)
        delay(60.seconds)
        setup.request(CoapCode.POST, isConfirmable = false)

        assertEquals(listOf(true, false, true), setup.requests().map { it.hasQBlock() })
    }

    @Test
    fun adr0008AResetToTheProbeTurnsQBlockOffForAMinuteAtMost() = runTest {
        val setup = setup(QBlockMode.PROBE, target = 1, losesTarget = true)

        setup.request(CoapCode.POST, isConfirmable = false)
        delay(60.seconds)
        setup.request(CoapCode.POST, isConfirmable = false)

        val probe = "/.well-known/core"
        assertEquals(listOf(probe, "/dispense", probe, "/dispense"), setup.requests().map { it.options.path })
        assertEquals(listOf(true, false, true, true), setup.requests().map { it.hasQBlock() })
    }

    @Test
    fun adr0008AResetToALaterBlockTeachesNothingEither() = runTest {
        val setup = setup(QBlockMode.ASSUME_SUPPORTED, target = 2, losesTarget = true)

        val failure = assertFailsWith<CoapException> { setup.request(CoapCode.POST, isConfirmable = true, size = 3000) }

        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, failure.reason)
        assertEquals(Capability.UNKNOWN, setup.known())
    }
}
