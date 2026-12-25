package dev.kcoap.coap

import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/** The `coap` URI of [path] at this transport's address. */
internal fun InMemoryTransport.uri(path: String = "/r"): String = "coap://${localEndpoint.host}:${localEndpoint.port}$path"

/** A server on [transport] that answers each request piggybacked with [answer]'s response, or not at all for null. */
internal fun StackFixture.scripted(transport: InMemoryTransport, answer: suspend (CoapMessage) -> CoapMessage?): Job =
    test.backgroundScope.launch {
        while (true) {
            val event = transport.receive() as DatagramEvent.Received
            val request = UdpMessageCodec.decode(event.datagram)
            if (!request.isRequest) continue
            val response = answer(request)?.toBuilder()?.apply {
                type = CoapMessageType.ACK
                messageId = request.messageId
                token = request.token
            }?.build() ?: continue
            transport.send(event.from, UdpMessageCodec.encode(response))
        }
    }

/**
 * For a request of [method] in a test of something else: the Content-Format that RFC 8132 §2.3.1 requires in a FETCH,
 * and without which a server cannot tell what a PATCH or iPATCH asks for. Nothing for another method.
 */
internal fun OptionSet.Builder.formatFor(method: CoapCode) {
    val needsOne = method == CoapCode.FETCH || method == CoapCode.PATCH || method == CoapCode.IPATCH
    if (needsOne) contentFormat(ContentFormat.OCTET_STREAM)
}

/** A client that puts every message on the wire as a test wrote it, one Confirmable request at a time. */
internal class RawClient(private val transport: InMemoryTransport, private val server: Endpoint) {
    private var next = 1
    val endpoint: Endpoint get() = transport.localEndpoint

    /** The answer to a request of [code] for [path] with [payload] and [options], on a token of its own. */
    suspend fun ask(code: CoapCode, path: String, payload: ByteArray = ByteArray(0), options: OptionSet.Builder.() -> Unit = {}): CoapMessage {
        val request = CoapMessage.request(code) {
            type = CoapMessageType.CON
            messageId = next++
            token = byteArrayOf(next.toByte(), (next shr 8).toByte())
            this.payload = payload
            options {
                uriPath(path)
                options()
            }
        }
        transport.send(server, UdpMessageCodec.encode(request))
        return UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram)
    }

    companion object {
        suspend fun of(fixture: StackFixture, server: dev.kcoap.coap.server.CoapServer): RawClient =
            RawClient(fixture.transport(), fixture.address(server.endpoint))
    }
}

/** Connections whose peer stops reading: once [isStalled], a write waits until [resume]. */
internal class StallingConnector(private val inner: Connector) : Connector by inner {
    var isStalled = false
    val resume = CompletableDeferred<Unit>()

    override suspend fun connect(peer: Endpoint): Connection {
        val connection = inner.connect(peer) as ByteStreamConnection
        return object : ByteStreamConnection by connection {
            override suspend fun write(bytes: ByteArray) {
                if (isStalled) resume.await()
                connection.write(bytes)
            }
        }
    }
}
