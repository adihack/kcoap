package dev.kcoap.transport.ktor

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.io.IOException

/** KtorTcpConnector with a host name in the peer. */
class ConnectorLookupTest {
    /** The listener is on 127.0.0.1 only, so ::1 refuses, as a host does whose service speaks IPv4 only. */
    @Test
    fun theNextAddressIsTriedAndTheConnectionKeepsThePeersName() = real {
        val asked = mutableListOf<String>()
        var listener = KtorTcpListener.bind("127.0.0.1")
        while (!ipv6Refuses(listener.localEndpoint.port)) {
            listener.close()
            listener = KtorTcpListener.bind("127.0.0.1")
        }
        val connector = KtorTcpConnector(HostLookup { name ->
            asked += name
            listOf("::1", "127.0.0.1").map { IpAddress.parse(it)!! }
        })
        try {
            val peer = Endpoint.Tcp("device.example", listener.localEndpoint.port)
            coroutineScope {
                val accepted = async { listener.accept() }
                val connection = connector.connect(peer)
                assertEquals<Endpoint>(peer, connection.remote)
                assertNotNull(accepted.await()).close()
                connection.close()
            }
            assertEquals(listOf("device.example"), asked)
        } finally {
            listener.close()
            connector.close()
        }
    }

    /** Not CONNECTION_CLOSED, after which a caller tries again. */
    @Test
    fun aRequestToAnUnknownHostFailsAsUnresolved() = real {
        val scope = CoroutineScope(Dispatchers.IO)
        val connector = KtorTcpConnector(HostLookup { throw IOException("Name or service not known") })
        val client = CoapClient(listOf(connector), scope)
        try {
            val failure = assertFailsWith<CoapException> { client.get("coap+tcp://nosuch.example/x") }
            assertEquals(CoapException.Reason.UNRESOLVED_HOST, failure.reason)
            assertEquals("Cannot resolve 'nosuch.example': Name or service not known", failure.message)
        } finally {
            client.close()
            scope.cancel()
        }
    }
}
