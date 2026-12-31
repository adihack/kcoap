package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * A kcoap server on 127.0.0.1, over UDP ([port]) and TCP ([tcpPort]), with the resources that the servers in `interop/` have, for their clients: `hello`, `big`
 * ([PeerRun.BIG]), `store` (PUT and GET), `tally` (POST; the answer says how many there were, so a request that ran
 * twice shows), `counter` (observable, counting every 0.3 s) and `separate` (an empty ACK first).
 */
internal class KcoapServer private constructor(private val server: CoapServer, val port: Int, val tcpPort: Int) {
    /** What the last PUT to `store` brought. */
    @Volatile
    var stored: ByteArray = ByteArray(0)
        private set

    suspend fun close() {
        server.close()
        server.endpoint.close()
    }

    companion object {
        suspend fun start(
            scope: CoroutineScope,
            security: ServerMessageSecurity?,
            blockSize: Int = 1024,
            endpoint: CoapEndpointConfig = CoapEndpointConfig.Default,
        ): KcoapServer {
            val transport = KtorUdpTransport.bind("127.0.0.1")
            val listener = KtorTcpListener.bind("127.0.0.1")
            val served = CoapEndpoint(scope, endpoint, transport, listeners = listOf(listener))
            val posts = AtomicInteger()
            val count = AtomicInteger()
            lateinit var peer: KcoapServer
            lateinit var counter: ObservableResource
            val config = CoapServerConfig(security = security, maxBlockSize = blockSize)
            val server = CoapServer(served, config) {
                resource("hello") { get { CoapResponse.content("hello from kcoap") } }
                resource("big") { get { CoapResponse.content(PeerRun.BIG) } }
                resource("store") {
                    get { CoapResponse.content(peer.stored) }
                    put {
                        peer.stored = payload
                        CoapResponse.changed()
                    }
                }
                resource("tally") {
                    post { CoapResponse(CoapCode.CHANGED, payload = "${posts.incrementAndGet()}".encodeToByteArray()) }
                }
                resource("separate") {
                    get {
                        delay(1500.milliseconds)
                        CoapResponse.content("late")
                    }
                }
                counter = resource("counter") {
                    observable()
                    get { CoapResponse.content("count ${count.get()}") }
                }
            }
            peer = KcoapServer(server, transport.localEndpoint.port, listener.localEndpoint.port)
            scope.launch {
                while (isActive) {
                    delay(300.milliseconds)
                    count.incrementAndGet()
                    counter.notifyObservers()
                }
            }
            return peer
        }
    }
}
