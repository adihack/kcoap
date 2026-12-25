package dev.kcoap.devicetests

import android.os.Looper
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.transport.ktor.KtorTcpConnector
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorTlsConnector
import dev.kcoap.transport.ktor.KtorTlsListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.TlsClientConfig
import dev.kcoap.transport.ktor.TlsServerConfig
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.withContext

/**
 * An app that does everything on its main thread, as `lifecycleScope` and `viewModelScope` do: Android throws
 * `NetworkOnMainThreadException` at whoever reads or writes a socket there.
 */
class MainThreadTest {
    private val body = ByteArray(50_000) { (it * 31).toByte() }

    @Test
    fun coap() = onMainThread { scope ->
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val server = CoapServer(transport, scope) { hello() }
        val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope)
        client.getsHello("coap://127.0.0.1:${transport.localEndpoint.port}")
        client.close()
        server.close()
    }

    @Test
    fun coapTcp() = onMainThread { scope ->
        val listener = KtorTcpListener.bind("127.0.0.1")
        val server = CoapServer(listOf(listener), scope) { hello() }
        val client = CoapClient(listOf(KtorTcpConnector()), scope)
        client.getsHello("coap+tcp://localhost:${listener.localEndpoint.port}")
        client.close()
        server.close()
    }

    @Test
    fun coapsTcp() = onMainThread { scope ->
        val config = TlsServerConfig(serverIdentity(), allowsAnyPortWithoutAlpn = true)
        val listener = KtorTlsListener.bind(config, "127.0.0.1")
        val server = CoapServer(listOf(listener), scope) { hello() }
        val client = CoapClient(listOf(KtorTlsConnector(TlsClientConfig(allowsAnyPortWithoutAlpn = true))), scope)
        client.getsHello("coaps+tcp://localhost:${listener.localEndpoint.port}")
        client.close()
        server.close()
    }

    private fun ResourceBuilder.hello() {
        resource("hello") {
            get { CoapResponse.content("Hello") }
        }
        resource("large") {
            get { CoapResponse.content(body) }
            put { if (payload.contentEquals(body)) CoapResponse.changed() else CoapResponse(CoapCode.BAD_REQUEST) }
        }
    }

    private suspend fun CoapClient.getsHello(origin: String) {
        assertEquals("Hello", get("$origin/hello").payloadAsText())
        assertContentEquals(body, get("$origin/large").payload)
        assertTrue(put("$origin/large", body).code.isSuccess)
    }

    private fun onMainThread(block: suspend (CoroutineScope) -> Unit) = real {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        try {
            withContext(Dispatchers.Main) {
                assertEquals(Looper.getMainLooper(), Looper.myLooper())
                block(scope)
            }
        } finally {
            scope.cancel()
        }
    }
}
