package dev.kcoap.coap.stack

import dev.kcoap.common.asException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Several [DatagramTransport]s as one, for a [CoapEndpoint] whose peers come over different links: one server for devices
 * on the network and on BLE, or one client that reaches both.
 *
 * ```
 * val transport = CombinedTransport(udp = KtorUdpTransport.bind(5683), links = mapOf("ble" to ble, "usb" to usb))
 * val server = CoapServer(transport, scope) { … }
 * ```
 *
 * A datagram for an [Endpoint.Udp] goes to [udp], and one for an [Endpoint.Opaque] to the transport in [links] that has
 * the name of its link, which is also the only one that may deliver datagrams from there. A message may be as large as
 * the transport of its peer takes.
 *
 * It fails as a whole when one of them does, and the endpoint closes. For a link that comes and goes, such as a radio
 * that is switched off, put a [ReopeningTransport] around that one. Peers that come and go are the transport's to
 * report ([DatagramEvent.SessionEnded]) and concern nobody else.
 *
 * It closes the transports when it is closed. None of them can be one for DTLS: two of those would number their
 * sessions alike, and a plain address could mean either.
 */
public class CombinedTransport(
    private val udp: DatagramTransport? = null,
    links: Map<String, DatagramTransport> = emptyMap(),
    loggerFactory: LoggerFactory = LoggerFactory.Global,
) : DatagramTransport {
    private val links = links.toMap()
    private val transports = listOfNotNull(udp) + this.links.values
    private val log = loggerFactory.logger(LogTags.TRANSPORT)

    init {
        require(transports.isNotEmpty()) { "No transport to combine" }
        require(transports.toSet().size == transports.size) { "A transport is there twice: $transports" }
    }

    /** What the transports received. Nothing is stored here, so each transport holds back what nobody takes. */
    private val events = Channel<DatagramEvent>(Channel.RENDEZVOUS)

    /** The coroutines that receive, one for each transport, from the first [receive] until [close]. */
    private val receivers = Job()
    private var isReceiving = false

    override val maxDatagramSize: Int = transports.minOf { it.maxDatagramSize }

    override fun maxDatagramSize(to: Endpoint): Int = transportOf(to)?.maxDatagramSize(to) ?: maxDatagramSize

    override suspend fun send(to: Endpoint, datagram: ByteArray) {
        val transport = requireNotNull(transportOf(to)) { "No transport for $to" }
        transport.send(to, datagram)
    }

    override suspend fun receive(): DatagramEvent {
        if (!isReceiving) {
            isReceiving = true
            // Not in the caller's own job: a receive that is under way goes on when the caller has its event.
            val scope = CoroutineScope(currentCoroutineContext() + receivers)
            val name = CoroutineName("coap-combined-transport")
            for (transport in transports) scope.launch(name) { receiveFrom(transport) }
        }
        return events.receive()
    }

    private suspend fun receiveFrom(transport: DatagramTransport) {
        try {
            while (true) {
                val event = transport.receive()
                if (isFrom(transport, event)) events.send(event)
            }
        } catch (thrown: Throwable) {
            events.close(failureOf(thrown))
        }
    }

    /**
     * Whether [event] is about a peer that [transport] is for. The answer to any other would go to another transport, and
     * whoever is there could pass for that peer.
     */
    private fun isFrom(transport: DatagramTransport, event: DatagramEvent): Boolean {
        val peer = when (event) {
            is DatagramEvent.Received -> event.from
            is DatagramEvent.SessionEnded -> event.endpoint
            DatagramEvent.LocalAddressChanged -> return true
        }
        if (transportOf(peer) === transport) return true
        log.error { "Dropped what $transport received from $peer: it is not the transport for such a peer" }
        return false
    }

    private fun transportOf(peer: Endpoint): DatagramTransport? = when (peer) {
        is Endpoint.Udp -> udp
        is Endpoint.Opaque -> links[peer.link]
        is Endpoint.Secure, is Endpoint.Tcp, is Endpoint.WebSocket -> null
    }

    /** Closes all the transports, also when closing one of them fails, and then throws the first failure. */
    override suspend fun close(): Unit = withContext(NonCancellable) {
        val failures = transports.mapNotNull { transport ->
            try {
                transport.close()
                null
            } catch (thrown: Throwable) {
                thrown.asException()
            }
        }
        receivers.cancel()
        events.close(IllegalStateException("${this@CombinedTransport} is closed"))
        failures.firstOrNull()?.let { throw it }
    }

    override fun toString(): String =
        "CombinedTransport(${(listOfNotNull(udp?.let { "udp" to it }) + links.toList()).joinToString { (name, it) -> "$name=$it" }})"
}
