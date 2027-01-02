package dev.kcoap.coap

import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.SessionEndReason

/**
 * A transport for a link named [name] that is no IP network, on the [transport] of a simulated one: its peers are
 * [Endpoint.Opaque], the port is their address. Like a radio it knows when one of them is gone ([disconnect]), and each
 * may take datagrams of another size ([sizes]).
 */
internal class OpaqueLink(val transport: InMemoryTransport, private val name: String) : DatagramTransport {
    val sizes = mutableMapOf<Endpoint, Int>()

    override val maxDatagramSize: Int get() = transport.maxDatagramSize

    override fun maxDatagramSize(to: Endpoint): Int = sizes[to] ?: maxDatagramSize

    /** How the peer at [address] on the network below appears here. */
    fun peer(address: Endpoint.Udp): Endpoint.Opaque = Endpoint.Opaque(name, "${address.port}")

    override suspend fun send(to: Endpoint, datagram: ByteArray) {
        require(to is Endpoint.Opaque && to.link == name) { "$to is not on the link $name" }
        require(datagram.size <= maxDatagramSize(to)) { "${datagram.size} bytes are too many for $to" }
        transport.send(Endpoint.Udp("127.0.0.1", to.address.toInt()), datagram)
    }

    override suspend fun receive(): DatagramEvent {
        val event = transport.receive()
        val address = (event as? DatagramEvent.Received)?.from as? Endpoint.Udp ?: return event
        return DatagramEvent.Received(peer(address), event.datagram)
    }

    fun disconnect(peer: Endpoint, reason: SessionEndReason = SessionEndReason.TIMEOUT) {
        transport.inject(DatagramEvent.SessionEnded(peer, reason))
    }

    override suspend fun close() {
        transport.close()
    }

    override fun toString(): String = "OpaqueLink($name)"
}
