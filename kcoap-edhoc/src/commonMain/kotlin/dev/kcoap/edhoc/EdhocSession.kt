package dev.kcoap.edhoc

import dev.kcoap.common.SecretGuard
import dev.kcoap.common.wipe
import dev.kcoap.crypto.CryptoBackend
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The output of a completed EDHOC session (RFC 9528 §4.1.3, §4.2): PRK_out, the EDHOC_Exporter for
 * application keys, EDHOC_KeyUpdate, and what was negotiated and authenticated.
 *
 * The Initiator gets its session after creating message_3, the Responder after verifying it. RFC 9528
 * §5.4.2 advises the Initiator not to persist the keys until message_4 or a protected message from the
 * Responder has been verified.
 *
 * After [destroy], every call that reads or derives key material throws [IllegalStateException]: the
 * wiped keys would otherwise derive predictable OSCORE secrets. A call that runs at the same time as [destroy] or
 * [keyUpdate] on another thread uses whole keys or throws. But two calls may then use the keys before and after an
 * update, and an OSCORE context takes several: whoever updates the keys of a session keeps its other calls out
 * meanwhile, with a `Mutex` for example. `toString()` never shows key material.
 */
@OptIn(ExperimentalAtomicApi::class)
public class EdhocSession internal constructor(
    /** This endpoint's role. */
    public val role: EdhocRole,
    /** The authentication method of the session. */
    public val method: EdhocMethod,
    /** The selected cipher suite; its application algorithms are what OSCORE uses. */
    public val cipherSuite: CipherSuite,
    /** C_I, chosen by the Initiator. */
    public val initiatorConnectionIdentifier: ConnectionIdentifier,
    /** C_R, chosen by the Responder. */
    public val responderConnectionIdentifier: ConnectionIdentifier,
    /** The peer's ID_CRED_x as received. */
    public val peerCredentialIdentifier: CredentialIdentifier,
    /** The peer's credential, which the session authenticated. */
    public val peerCredential: AuthenticationCredential,
    prkOut: ByteArray,
    prkExporter: ByteArray,
    crypto: CryptoBackend,
) {
    private val keySchedule = KeySchedule(cipherSuite, crypto)

    /** PRK_out and PRK_exporter until the next [keyUpdate]. */
    private class Keys(private val prkOut: ByteArray, private val prkExporter: ByteArray) {
        private val guard = SecretGuard(prkOut, prkExporter)

        fun prkOut(): ByteArray? = guard.read { prkOut.copyOf() }

        fun prkExporter(): ByteArray? = guard.read { prkExporter.copyOf() }

        fun destroy(): Unit = guard.destroy()
    }

    /** Null once this is [destroyed][destroy]. */
    private val keys = AtomicReference<Keys?>(Keys(prkOut.copyOf(), prkExporter.copyOf()))

    /** The connection identifier this endpoint chose, which with OSCORE is its Recipient ID (RFC 9528 §3.3.3). */
    public val ownConnectionIdentifier: ConnectionIdentifier
        get() = if (role == EdhocRole.INITIATOR) initiatorConnectionIdentifier else responderConnectionIdentifier

    /** The connection identifier the peer chose, which with OSCORE is this endpoint's Sender ID. */
    public val peerConnectionIdentifier: ConnectionIdentifier
        get() = if (role == EdhocRole.INITIATOR) responderConnectionIdentifier else initiatorConnectionIdentifier

    /**
     * A copy of PRK_out, the session key (RFC 9528 §4.1.3). Secret: store it only where keys belong.
     *
     * @throws IllegalStateException after [destroy].
     */
    public fun prkOut(): ByteArray = read { it.prkOut() }

    /**
     * A copy of PRK_exporter = EDHOC_KDF( PRK_out, 10, h'', hash_length ) (RFC 9528 §4.1.3). Secret.
     *
     * @throws IllegalStateException after [destroy].
     */
    public fun prkExporter(): ByteArray = read { it.prkExporter() }

    /**
     * `EDHOC_Exporter( exporter_label, context, length ) = EDHOC_KDF( PRK_exporter, exporter_label, context,
     * length )` (RFC 9528 §4.2.1). Each (label, context) pair must serve a single purpose.
     *
     * @throws IllegalStateException after [destroy].
     */
    public suspend fun exporter(label: Int, context: ByteArray, length: Int): ByteArray {
        require(label >= 0) { "Exporter labels are unsigned, got $label" }
        require(length > 0) { "Exporter output must not be empty" }
        val prk = prkExporter()
        return try {
            keySchedule.kdf(prk, label, context, length)
        } finally {
            prk.wipe()
        }
    }

    /**
     * The OSCORE Master Secret, `EDHOC_Exporter( 0, h'', oscore_key_length )` (RFC 9528 Appendix A.1). The
     * default length is the key length of the application AEAD.
     *
     * @throws IllegalStateException after [destroy].
     */
    public suspend fun oscoreMasterSecret(length: Int = cipherSuite.appAead.keyLength): ByteArray =
        exporter(EXPORTER_OSCORE_MASTER_SECRET, ByteArray(0), length)

    /**
     * The OSCORE Master Salt, `EDHOC_Exporter( 1, h'', oscore_salt_length )`, 8 bytes by default
     * (RFC 9528 Appendix A.1).
     *
     * @throws IllegalStateException after [destroy].
     */
    public suspend fun oscoreMasterSalt(length: Int = DEFAULT_OSCORE_SALT_LENGTH): ByteArray =
        exporter(EXPORTER_OSCORE_MASTER_SALT, ByteArray(0), length)

    /**
     * EDHOC_KeyUpdate (RFC 9528 Appendix H): PRK_out becomes `EDHOC_KDF( PRK_out, 11, context, hash_length )`
     * and PRK_exporter is derived anew. The old keys are wiped, which is what gives forward secrecy; keys
     * already exported from them are the caller's to delete. Both parties must use the same [context].
     *
     * @throws IllegalStateException after [destroy], or when another update or [destroy] came first at the same time.
     */
    public suspend fun keyUpdate(context: ByteArray) {
        val old = keys.load() ?: gone()
        val prkOut = old.prkOut() ?: gone()
        val newPrkOut = try {
            keySchedule.keyUpdate(prkOut, context)
        } finally {
            prkOut.wipe()
        }
        val new = try {
            Keys(newPrkOut, keySchedule.prkExporter(newPrkOut))
        } catch (e: Throwable) {
            newPrkOut.wipe()
            throw e
        }
        if (!keys.compareAndSet(old, new)) {
            new.destroy()
            gone()
        }
        old.destroy()
    }

    /**
     * Wipes PRK_out and PRK_exporter. Every call that reads or derives keys throws afterwards; calling this
     * again does nothing.
     */
    public fun destroy() {
        keys.exchange(null)?.destroy()
    }

    /** What [copy] takes of the current keys. An update wipes the old ones after it put the new ones in their place. */
    private inline fun read(copy: (Keys) -> ByteArray?): ByteArray {
        while (true) {
            val copied = copy(keys.load() ?: gone())
            if (copied != null) return copied
        }
    }

    private fun gone(): Nothing = throw IllegalStateException(
        if (keys.load() == null) "The EDHOC session was destroyed" else "The keys were updated meanwhile",
    )

    override fun toString(): String =
        "EdhocSession($role, method ${method.value}, suite ${cipherSuite.value}, " +
            "C_I=$initiatorConnectionIdentifier, C_R=$responderConnectionIdentifier, peer=$peerCredential)"

    public companion object {
        /** Exporter label of the OSCORE Master Secret (RFC 9528 §10.1). */
        public const val EXPORTER_OSCORE_MASTER_SECRET: Int = 0

        /** Exporter label of the OSCORE Master Salt (RFC 9528 §10.1). */
        public const val EXPORTER_OSCORE_MASTER_SALT: Int = 1

        /** oscore_salt_length by default (RFC 9528 Appendix A.1). */
        public const val DEFAULT_OSCORE_SALT_LENGTH: Int = 8
    }
}
