package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.common.constantTimeEquals
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.transport.Endpoint
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Asks a client to show that it receives at its address before the server computes message_2 for it (RFC 9528
 * Appendix A.2, RFC 9175 §2.4): a 4.01 with an Echo value, which the client returns with its message_1.
 *
 * The value is an integrity-protected timestamp (RFC 9175 Appendix A, item 2): the time it was made and a MAC over it
 * and the client's address, under a key that only this object has. So the server keeps nothing for a client that never
 * answers, however many addresses a flood claims, and a value verifies only the address it was sent to, for
 * [LIFETIME]. A challenge or a check costs one HMAC. A client may use its value again within that time, which shows
 * the same thing again.
 */
internal class AddressCheck(private val crypto: CryptoBackend, timeSource: TimeSource) {
    private val start = timeSource.markNow()
    private val lock = Mutex()

    /** Made with the first challenge, so that a server that never needs one asks the backend for nothing. */
    private var key: ByteArray? = null

    /** The Echo value for [peer], made now. */
    suspend fun challenge(peer: Endpoint): ByteArray {
        val time = now().toBytes()
        return time + mac(time, peer)
    }

    /** Whether [echo] is a value this object made for [peer] at most [LIFETIME] ago. */
    suspend fun isVerified(peer: Endpoint, echo: ByteArray): Boolean {
        if (echo.size != TIME_LENGTH + MAC_LENGTH) return false
        val time = echo.copyOf(TIME_LENGTH)
        if (!constantTimeEquals(mac(time, peer), echo.copyOfRange(TIME_LENGTH, echo.size))) return false
        return now() - time.toLong() <= LIFETIME.inWholeMilliseconds
    }

    private suspend fun mac(time: ByteArray, peer: Endpoint): ByteArray {
        return crypto.hmac(HashAlgorithm.SHA_256, key(), time + address(peer).encodeToByteArray()).copyOf(MAC_LENGTH)
    }

    /** The one key of this object: of two first challenges at the same time, one makes it and both use it. */
    private suspend fun key(): ByteArray {
        lock.withLock { key }?.let { return it }
        val fresh = crypto.randomBytes(KEY_LENGTH)
        return lock.withLock { key ?: fresh.also { key = it } }
    }

    private fun now(): Long = start.elapsedNow().inWholeMilliseconds

    companion object {
        private const val KEY_LENGTH = 32
        private const val TIME_LENGTH = 8

        /** 128 bits, twice the 64 that RFC 9175 §5 asks for; the option takes 40 bytes. */
        private const val MAC_LENGTH = 16

        /** Long enough for every retransmission of the request that brings the value back (RFC 7252 §4.8.2). */
        val LIFETIME = TransmissionParameters.Default.maxTransmitWait.inWholeMilliseconds.milliseconds

        /**
         * Whether anyone can send in the name of [peer]. Not on a connection, nor over DTLS: their handshakes took
         * the peer to receive at its address.
         */
        fun isSpoofable(peer: Endpoint): Boolean = when (peer) {
            is Endpoint.Udp, is Endpoint.Opaque -> true
            is Endpoint.Secure, is Endpoint.Tcp, is Endpoint.WebSocket -> false
        }

        /** What identifies the address of [peer]; the length keeps a link and an address apart. */
        private fun address(peer: Endpoint): String = when (peer) {
            is Endpoint.Udp -> "udp ${peer.port} ${peer.host}"
            is Endpoint.Opaque -> "opaque ${peer.link.length} ${peer.link}${peer.address}"
            is Endpoint.Secure, is Endpoint.Tcp, is Endpoint.WebSocket -> peer.toString()
        }

        private fun Long.toBytes() = ByteArray(TIME_LENGTH) { (this ushr (8 * (TIME_LENGTH - 1 - it))).toByte() }

        private fun ByteArray.toLong(): Long = fold(0L) { value, byte -> (value shl 8) or (byte.toLong() and 0xFF) }
    }
}
