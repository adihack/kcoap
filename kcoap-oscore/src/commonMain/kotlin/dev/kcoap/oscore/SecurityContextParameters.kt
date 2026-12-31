package dev.kcoap.oscore

import dev.kcoap.common.toHex
import dev.kcoap.common.wipe
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.HashAlgorithm
import kotlin.concurrent.Volatile

/**
 * The input parameters of an OSCORE security context (RFC 8613 §3.2), as agreed out of band or derived
 * by EDHOC. [SecurityContext.derive] turns them into keys, and the context does not need them afterwards: [destroy]
 * them then, unless the application derives from them again. [ClientRederivation] and [ServerRederivation] do that for
 * as long as they are in use, so theirs stay.
 *
 * @param masterSecret the Master Secret; required.
 * @param senderId this endpoint's Sender ID; the empty string is legitimate.
 * @param recipientId the peer's Sender ID.
 * @param masterSalt the Master Salt; empty by default.
 * @param idContext the ID Context, or null when none is used.
 * @param includeIdContext whether requests carry the ID Context as 'kid context' (RFC 8613 §5.1), for
 *   servers that select contexts by it. It has at most 255 bytes then (§6.1).
 * @param aeadAlgorithm the AEAD. Its nonce has at least 7 bytes, which every algorithm of [AeadAlgorithm] keeps to
 *   (§12.6). None of them needs an unpredictable nonce, which OSCORE does not support, or a limit for the Sender
 *   Sequence Number below [SecurityContext.MAX_SEQUENCE_NUMBER].
 * @param replayWindowSize the anti-replay window, 32 by default (§3.2.2); at most 64.
 */
public class SecurityContextParameters(
    masterSecret: ByteArray,
    senderId: ByteArray,
    recipientId: ByteArray,
    masterSalt: ByteArray = ByteArray(0),
    idContext: ByteArray? = null,
    public val aeadAlgorithm: AeadAlgorithm = AeadAlgorithm.AES_CCM_16_64_128,
    public val hkdfAlgorithm: HashAlgorithm = HashAlgorithm.SHA_256,
    public val includeIdContext: Boolean = false,
    public val replayWindowSize: Int = 32,
) {
    private val secret = masterSecret.copyOf()
    private val salt = masterSalt.copyOf()
    private val sender = senderId.copyOf()
    private val recipient = recipientId.copyOf()
    private val context = idContext?.copyOf()

    init {
        require(secret.isNotEmpty()) { "The Master Secret must not be empty" }
        // §12.6: the nonce holds a Partial IV of 5 bytes, the length of the ID and the ID (§5.2).
        require(aeadAlgorithm.nonceLength >= MIN_NONCE_LENGTH) {
            "The nonce of $aeadAlgorithm is shorter than $MIN_NONCE_LENGTH bytes (RFC 8613 §12.6)"
        }
        // RFC 8613 §3.3: IDs are at most nonce length minus 6 bytes, so they fit the nonce (§5.2).
        val maxIdLength = aeadAlgorithm.nonceLength - 6
        require(sender.size <= maxIdLength) { "Sender ID longer than $maxIdLength bytes" }
        require(recipient.size <= maxIdLength) { "Recipient ID longer than $maxIdLength bytes" }
        require(!sender.contentEquals(recipient)) { "Sender and Recipient ID must differ, or keys and nonces repeat" }
        require(!hkdfAlgorithm.isXof) { "OSCORE uses an HMAC-based HKDF (RFC 8613 §3.2.1)" }
        require(replayWindowSize in 1..64) { "Replay window size must be 1..64" }
        require(!includeIdContext || context != null) { "includeIdContext needs an ID Context" }
        require(!includeIdContext || (context?.size ?: 0) <= MAX_KID_CONTEXT_LENGTH) {
            "An ID Context of more than $MAX_KID_CONTEXT_LENGTH bytes does not fit a request (RFC 8613 §6.1)"
        }
    }

    /** Whether [destroy] was called. */
    @Volatile
    internal var isDestroyed: Boolean = false
        private set

    /**
     * A copy of the Master Secret, for provisioning and persistence code. A function, so every copy of the
     * secret shows at the call site; wipe the copy when done with it.
     *
     * @throws IllegalStateException after [destroy].
     */
    public fun masterSecret(): ByteArray = copyOf(secret)

    /**
     * A copy of the Master Salt; secret-derived when EDHOC exported it (RFC 9528 Appendix A.1).
     *
     * @throws IllegalStateException after [destroy].
     */
    public fun masterSalt(): ByteArray = copyOf(salt)

    /**
     * Overwrites the Master Secret and Salt held here; no context can be derived from these parameters any more, while
     * those derived before go on. The arrays the constructor was given are the caller's to wipe. Call it only when no
     * [SecurityContext.derive] is running on them. Calling it again does nothing.
     */
    public fun destroy() {
        isDestroyed = true
        secret.wipe()
        salt.wipe()
    }

    internal fun checkNotDestroyed(): Unit = check(!isDestroyed) { "The parameters $name are destroyed" }

    /**
     * The same with [idContext], for a derivation of Appendix B.2, or null once these are [destroyed][destroy]. The
     * caller destroys it.
     */
    internal fun withIdContext(idContext: ByteArray, includeIdContext: Boolean): SecurityContextParameters? {
        val copy = SecurityContextParameters(
            secret, sender, recipient, salt, idContext, aeadAlgorithm, hkdfAlgorithm, includeIdContext,
            replayWindowSize,
        )
        // After copying, as in copyOf: what was wiped meanwhile is no secret, and what was not must not stay.
        if (!isDestroyed) return copy
        copy.destroy()
        return null
    }

    /** Asks after copying, so that a [destroy] at the same time never lets out zeros as a secret. */
    private fun copyOf(value: ByteArray): ByteArray = value.copyOf().also { checkNotDestroyed() }

    public val senderId: ByteArray get() = sender.copyOf()
    public val recipientId: ByteArray get() = recipient.copyOf()
    public val idContext: ByteArray? get() = context?.copyOf()

    /** A stable name for persistence and logs: the IDs, never the secret. */
    public val name: String get() = "sid=${sender.toHex()},rid=${recipient.toHex()}" + (context?.let { ",idc=${it.toHex()}" } ?: "")

    override fun toString(): String = "SecurityContextParameters($name, $aeadAlgorithm)"

    private companion object {
        /** RFC 8613 §12.6: 56 bits. */
        const val MIN_NONCE_LENGTH = 7

        /** The length of 'kid context' is one byte (§6.1). */
        const val MAX_KID_CONTEXT_LENGTH = 255
    }
}
