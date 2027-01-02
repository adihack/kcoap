package dev.kcoap.transport

/**
 * Datagrams in, datagrams out: UDP, multicast, non-IP links, and DTLS through [DatagramSecurity].
 * Used by the RFC 7252 messaging layer (CON/NON/ACK/RST, deduplication, retransmission).
 *
 * For the author of a transport: a CoAP endpoint calls [receive] from one coroutine, again after each event, and [send]
 * from any number of coroutines at once, also while [receive] waits. [close] may come while either runs. The messaging
 * layer copes with datagrams that are lost, repeated or out of order (RFC 7252 §4), but not with parts of one.
 */
public interface DatagramTransport {
    /**
     * Largest datagram [send] accepts. Channel security lowers it by the record overhead, and the
     * messaging layer derives the maximum message size and block size from it, never from a constant.
     * An endpoint reads it once, when it is created. Where it is not the same for every peer, this is the smallest, and
     * [maxDatagramSize] with an endpoint says what one of them takes.
     */
    public val maxDatagramSize: Int

    /**
     * Largest datagram [send] accepts for [to], for a transport whose links differ, as the MTU of a BLE connection is
     * agreed with each device. An endpoint asks before every message and chooses its blocks by the answer, so this is
     * quick, never fails, and does not become less while a body is under way, whose blocks would no longer fit.
     */
    public fun maxDatagramSize(to: Endpoint): Int = maxDatagramSize

    /**
     * Hands [datagram] to the network, which may lose it. It must not change the array: the messaging layer sends the
     * same one again when no answer comes. It should not wait for long: the endpoint may send from the coroutine that
     * receives, and does not cancel a send together with the request it belongs to.
     *
     * @throws IllegalArgumentException when this transport can never send it: for an [Endpoint] of a kind it does not
     *   serve, an address it cannot reach, or more than [maxDatagramSize] bytes. The message fails at once, for a
     *   client's request with the reason `TRANSPORT_FAILED`; the endpoint goes on.
     * @throws SessionEndedException when [to] is gone and never comes back, as an [Endpoint.Secure] whose session ended.
     *   All that belongs to it ends, as for [DatagramEvent.SessionEnded].
     * @throws Exception of the transport's own kind for what may pass, such as a route that is missing for now. It
     *   counts as a lost datagram, which a retransmission covers (RFC 7252 §4.2).
     */
    public suspend fun send(to: Endpoint, datagram: ByteArray)

    /**
     * Waits for the next datagram or the next end of a session.
     *
     * @throws Exception of the transport's own kind when nothing can be received any more, because the socket is gone
     *   or [close] was called. The endpoint closes then, and its calls fail with the reason `TRANSPORT_FAILED`. What
     *   concerns one peer or one datagram, such as an ICMP error, must therefore not be thrown but passed over.
     */
    public suspend fun receive(): DatagramEvent

    /**
     * Closes the transport and frees what it holds, such as its port. A [receive] that waits ends with an exception, and
     * [send] throws from then on. Idempotent. The endpoint calls it when it closes, and waits for it.
     */
    public suspend fun close()
}

/** What a [DatagramTransport] hands to the messaging layer. */
public sealed interface DatagramEvent {
    /**
     * One whole [datagram], which belongs to the caller and may be larger than [DatagramTransport.maxDatagramSize].
     * [from] equals the endpoint that [DatagramTransport.send] takes for the same peer, since a response matches its
     * request by the endpoint it comes from (RFC 7252 §5.3.2).
     */
    public class Received(public val from: Endpoint, public val datagram: ByteArray) : DatagramEvent

    /**
     * The peer at [endpoint] is gone: its DTLS session ended or was replaced by a new handshake, or its link did, such as
     * a BLE connection or a cable, for a transport that notices. The others at the same transport go on.
     *
     * The endpoint fails what is in progress with the peer instead of sending it again, which RFC 7252 §9.1.1 forbids
     * across DTLS epochs, and ends its observations, block-wise transfers and deduplication. The client registers again
     * through a new session or link. OSCORE contexts and handshakes of EDHOC stay, as they belong to no address.
     *
     * An [Endpoint.Secure] never comes back. Any other may, with the same address, and is a new peer then. Such a
     * transport reports the end here, before the first datagram of the next link, and not by a [SessionEndedException]
     * that could overtake it: a send to a peer that is away is a datagram lost.
     */
    public class SessionEnded(public val endpoint: Endpoint, public val reason: SessionEndReason) : DatagramEvent

    /**
     * From now on datagrams leave from another address or port, for example because the transport had to open a new
     * socket. Every peer sees a new peer, so what the old address stood for there is gone, observations above all. The
     * endpoint acts as if the application had called `CoapEndpoint.networkChanged`.
     */
    public data object LocalAddressChanged : DatagramEvent
}

/** Why a session or a link ended ([DatagramEvent.SessionEnded]). */
public enum class SessionEndReason {
    /** The peer ended it, over DTLS with a `close_notify`. */
    CLOSED_BY_PEER,

    /** This side closed it, for example to free resources (RFC 7252 §9.1.1 allows this). */
    CLOSED_LOCALLY,

    /** A fatal alert was sent or received. */
    ALERT,

    /** Handshake retransmissions or idle time ran out, or the peer is out of reach. */
    TIMEOUT,

    /** A new handshake or a new link with the same peer replaced it. */
    REPLACED,
}

/** Thrown by [DatagramTransport.send] when the session or the link to [endpoint] has ended. */
public class SessionEndedException(
    public val endpoint: Endpoint,
    public val reason: SessionEndReason,
) : Exception("Session ended ($reason): $endpoint")

/**
 * A connection for CoAP over a reliable transport (RFC 8323): a [ByteStreamConnection] (TCP, TLS) or a
 * [MessageConnection] (WebSocket). The CoAP endpoint runs one reliable messaging layer per connection,
 * so tokens and signaling state (CSM, Ping, Release, Abort) are scoped to it (RFC 8323 §3.3, §4.3).
 *
 * Opened by a [Connector] or accepted by a [ConnectionListener]; [close] may be called more than once.
 *
 * A CoAP endpoint reads a connection from one coroutine and writes it from another, on any thread. So an implementation
 * must allow one read and one write at the same time, and [close] during both. It never gets two reads or two writes at
 * the same time from an endpoint, which puts its messages in order itself.
 */
public sealed interface Connection {
    /** The peer. For a connection a [Connector] opened, the [Endpoint] it was asked to connect to. */
    public val remote: Endpoint

    /** The peer as authenticated by TLS, or [PeerIdentity.None] without TLS. */
    public val peerIdentity: PeerIdentity

    /**
     * Closes the connection; afterwards reading reports its end. Idempotent. What was written before still goes out
     * while the peer takes it, but a peer that takes nothing must not hold this up: an implementation gives up on it
     * after a moment and frees the socket. It is also called while a write is suspended, or after one was cancelled,
     * and then nothing needs to go out any more.
     */
    public suspend fun close()
}

/**
 * A byte stream: TCP or TLS (RFC 8323 `coap+tcp`, `coaps+tcp`). The reliable messaging layer does the
 * Len/TKL framing on top. One messaging-layer instance per connection, so tokens are scoped to it.
 */
public interface ByteStreamConnection : Connection {
    override val remote: Endpoint

    /** The peer as authenticated by TLS, or [PeerIdentity.None] on plain TCP. */
    override val peerIdentity: PeerIdentity

    /**
     * Reads up to [length] bytes into [into] at [offset]. Returns the count, or -1 at end of stream. The endpoint uses
     * [into] again for its next read, so an implementation must not keep it.
     *
     * @throws Exception of the transport's own kind when the connection failed; its message becomes the reason that
     *   callers see.
     */
    public suspend fun read(into: ByteArray, offset: Int, length: Int): Int

    /**
     * Writes all of [bytes]; the bytes belong to the connection afterwards. Suspends while the peer takes no more, so
     * that what is written and not sent yet stays bounded. It must end when it is cancelled: that is how a peer that
     * does not read is dropped, and the connection is then only closed.
     */
    public suspend fun write(bytes: ByteArray)

    override suspend fun close()
}

/**
 * A message stream: WebSocket (RFC 8323 `coap+ws`, `coaps+ws`), one CoAP message per binary frame. TLS
 * for `coaps+ws` is always the WebSocket client's own (`wss://`), also in browsers.
 */
public interface MessageConnection : Connection {
    override val remote: Endpoint

    /** The peer as authenticated by TLS, or [PeerIdentity.None] on plain WebSocket. */
    override val peerIdentity: PeerIdentity

    /**
     * Sends [message] as one binary frame; the bytes belong to the connection afterwards. Suspends while the peer
     * takes no more and ends when it is cancelled, as [ByteStreamConnection.write] does.
     */
    public suspend fun send(message: ByteArray)

    /**
     * The next message (a whole binary frame, reassembled if fragmented), or null once the connection has closed.
     *
     * @throws Exception of the transport's own kind when the connection failed or the peer closed it with an error;
     *   its message becomes the reason that callers see.
     */
    public suspend fun receive(): ByteArray?

    /**
     * Says that no message above [maxMessageSize] bytes is wanted, the Max-Message-Size that the endpoint announces
     * (RFC 8323 §5.3.1), so that the transport can refuse a larger one before it takes memory for it. The endpoint
     * calls it once, when it takes the connection over, and still checks every message itself; an implementation may
     * let somewhat larger ones pass, or do nothing, as this one does.
     */
    public fun limitMessageSize(maxMessageSize: Long) {}

    override suspend fun close()
}

/**
 * Opens connections for CoAP over reliable transports (RFC 8323 §8): `coap+tcp` and `coaps+tcp` to an
 * [Endpoint.Tcp], `coap+ws` and `coaps+ws` to an [Endpoint.WebSocket]. A CoAP endpoint calls it when a
 * request needs a connection to a peer it has none to, and closes it when the endpoint closes.
 */
public interface Connector {
    /**
     * The schemes whose endpoints [connect] accepts. Listing `coaps+tcp` or `coaps+ws` is the connector's word that
     * its connections for them run TLS (RFC 8323 §9): a CoAP client sends to such a URI only when a connector or
     * listener of its endpoint serves the scheme.
     */
    public val schemes: Set<CoapScheme>

    /**
     * Opens a connection to [peer], whose [Connection.remote] is [peer]. A WebSocket connector includes
     * the opening handshake with the subprotocol `coap` at `/.well-known/coap` (RFC 8323 §4.1, §8.3);
     * a TLS connector the handshake, offering ALPN [CoapScheme.ALPN] where its TLS stack can (RFC 8323 §8.2
     * requires it on every port but 5684).
     *
     * The endpoint makes one attempt at a time for each peer, but attempts for different peers run at the same time. It
     * cancels an attempt that takes too long, which must leave no connection open.
     *
     * @throws IllegalArgumentException for an endpoint of a scheme not in [schemes].
     * @throws Exception of the transport's own kind when the connection cannot be opened.
     */
    public suspend fun connect(peer: Endpoint): Connection

    /**
     * Releases what the connector holds, such as a socket selector. Open connections stay open. A call of [connect] may
     * still be running.
     */
    public suspend fun close() {}
}

/**
 * Accepts connections for CoAP over reliable transports: a TCP server socket, or a WebSocket endpoint at
 * `/.well-known/coap` that requires the subprotocol `coap` (RFC 8323 §4.1).
 */
public interface ConnectionListener {
    /** The scheme of the accepted connections; `coaps+tcp` or `coaps+ws` only when they run TLS (RFC 8323 §9). */
    public val scheme: CoapScheme

    /**
     * The next connection, or null once the listener is closed, and only then. The endpoint calls it from one
     * coroutine, one call at a time.
     *
     * @throws Exception of the transport's own kind when this attempt failed, for example because the process may open
     *   no more descriptors. The listener goes on: the endpoint calls again after a pause.
     */
    public suspend fun accept(): Connection?

    /** Stops accepting, also while a call of [accept] waits. Connections already accepted stay open. Idempotent. */
    public suspend fun close()
}
