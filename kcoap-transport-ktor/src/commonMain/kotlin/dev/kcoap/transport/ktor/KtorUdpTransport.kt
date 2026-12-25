package dev.kcoap.transport.ktor

import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.KcoapException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import kotlinx.coroutines.CancellationException
import kotlinx.io.IOException

/**
 * A UDP [DatagramTransport] for `coap` on every target that has sockets: the JVM and Android, Apple platforms and
 * Linux. The sockets are ktor-network's on the JVM and the operating system's on the native targets, where they wait
 * on ktor's selector.
 *
 * Peers are reported as [Endpoint.Udp] with the address in [dev.kcoap.transport.IpLiteral] canonical form, never by host
 * name, so responses match requests by endpoint equality. An IPv6 link-local peer has the name of the interface it
 * is reached through as its zone, `fe80::1%eth0` (RFC 4007 §11), or is written as the application last sent to it: with
 * the interface's index as its zone, or with none where the system picks the interface.
 *
 * [maxDatagramSize] is what the CoAP layer may send; RFC 7252 §4.6 recommends 1152 bytes when the path MTU is
 * unknown, which the default follows. Received datagrams may be larger.
 *
 * ```
 * val transport = KtorUdpTransport.bind(port = 5683)
 * ```
 */
public class KtorUdpTransport private constructor(
    private val socket: UdpSocket,
    private val selector: SelectorManager?,
    override val maxDatagramSize: Int,
    loggerFactory: LoggerFactory,
) : DatagramTransport {
    private val log = loggerFactory.logger(LogTags.TRANSPORT)

    private val spellings = PeerSpellings()

    /** The address and port the socket is bound to. */
    public val localEndpoint: Endpoint.Udp = Endpoint.Udp(socket.local.ip.text, socket.local.port)

    /**
     * @throws IllegalArgumentException for anything but an [Endpoint.Udp] with an IP address, for an IPv6 address
     *   when the transport is bound to an IPv4 one, and for a datagram above [maxDatagramSize].
     * @throws IOException when the socket fails or is closed, or this host has no interface, or no longer, that the
     *   zone of an IPv6 address names.
     */
    override suspend fun send(to: Endpoint, datagram: ByteArray) {
        require(to is Endpoint.Udp) { "A UDP transport cannot reach $to" }
        require(datagram.size <= maxDatagramSize) { "Datagram of ${datagram.size} bytes exceeds $maxDatagramSize" }
        val address = requireNotNull(addressOf(to)) { "A UDP peer has an IP address, which '${to.host}' is not: look the name up first" }
        require(!address.isIpv6 || socket.local.ip.isIpv6) {
            "A UDP socket on the IPv4 address ${socket.local.ip} cannot reach $address; bind to :: to reach both"
        }
        // Before sending: the answer may be there when send returns.
        val undo = spellings.sent(to.host, address)
        try {
            socket.send(datagram, SocketAddress(address, to.port))
        } catch (e: Throwable) {
            undo()
            throw e
        }
        log.trace { "Sent ${datagram.size} bytes to $to" }
    }

    /** The address of [peer], null when it has a name instead. Interfaces come and go, so a missing one is no mistake. */
    private fun addressOf(peer: Endpoint.Udp): IpAddress? = try {
        IpAddress.parse(peer.host)
    } catch (e: IllegalArgumentException) {
        throw IOException("Cannot reach $peer. ${e.message}", e)
    }

    /**
     * The next datagram, which may be empty (RFC 768).
     *
     * @throws IOException once the transport is closed, or when its socket fails.
     */
    override suspend fun receive(): DatagramEvent {
        val received = socket.receive()
        val from = Endpoint.Udp(spellings.hostOf(received.from.ip), received.from.port)
        log.trace { "Received ${received.bytes.size} bytes from $from" }
        return DatagramEvent.Received(from, received.bytes)
    }

    override suspend fun close() {
        socket.close()
        selector?.close()
        log.info { "Closed UDP socket $localEndpoint" }
    }

    override fun toString(): String = "KtorUdpTransport($localEndpoint)"

    public companion object {
        /** RFC 7252 §4.6: the message size to assume when nothing is known about the path. */
        public const val DEFAULT_MAX_DATAGRAM_SIZE: Int = 1152

        /**
         * Binds a UDP socket to [host], an IP address or a name of this host, and [port] (0 picks a free port).
         * `::` serves IPv4 and IPv6 peers. So does the default, `0.0.0.0`, on the JVM, unless the
         * `java.net.preferIPv4Stack` property is set; on the native targets it serves IPv4 only.
         *
         * @param selector the ktor selector to use; when null, the transport creates one and closes it with the
         *   transport. A selector takes a thread, so a process with many transports gives them all the same one.
         * @param receiveBufferSize the bytes of arrived datagrams the system is asked to keep until they are read
         *   (SO_RCVBUF); null leaves its default. What arrives while the buffer is full is lost, and comes again only
         *   seconds later (RFC 7252 §4.2). A server wants more than the default: when a resource with a thousand
         *   observers changes, a thousand ACKs arrive at once, and Linux keeps about 270 small datagrams by default. It
         *   gives at most `net.core.rmem_max`, and takes the memory only while datagrams wait.
         * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST] when [host] is a name without an address.
         * @throws IOException when the socket cannot be bound, for example because the port is taken.
         */
        @Throws(KcoapException::class, IOException::class, CancellationException::class)
        public suspend fun bind(
            host: String = "0.0.0.0",
            port: Int = 0,
            maxDatagramSize: Int = DEFAULT_MAX_DATAGRAM_SIZE,
            selector: SelectorManager? = null,
            loggerFactory: LoggerFactory = LoggerFactory.Global,
            receiveBufferSize: Int? = null,
        ): KtorUdpTransport {
            require(port in 0..65535) { "Port out of range: $port" }
            require(maxDatagramSize in MIN_DATAGRAM_SIZE..MAX_UDP_PAYLOAD) { "Datagram size out of range: $maxDatagramSize" }
            require(receiveBufferSize == null || receiveBufferSize > 0) {
                "Receive buffer size out of range: $receiveBufferSize"
            }
            val address = SocketAddress(HostLookup().bindAddressOf(host), port)
            val owned = if (selector == null) openSelector() else null
            val socket = try {
                bindingTo(address) { bindUdpSocket(address, selector ?: owned!!, receiveBufferSize) }
            } catch (e: Throwable) {
                owned?.close()
                throw e
            }
            return KtorUdpTransport(socket, owned, maxDatagramSize, loggerFactory).also { transport ->
                loggerFactory.logger(LogTags.TRANSPORT).info { "Bound UDP socket ${transport.localEndpoint}" }
            }
        }

        /** The largest UDP payload over IPv4. */
        private const val MAX_UDP_PAYLOAD = 65507

        /** A CoAP header and a 16-byte block need at least this much. */
        private const val MIN_DATAGRAM_SIZE = 64
    }
}
