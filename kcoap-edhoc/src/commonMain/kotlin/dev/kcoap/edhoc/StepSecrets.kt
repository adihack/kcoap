package dev.kcoap.edhoc

/**
 * The secrets a protocol step computes on its way: shared secrets, PRKs, keys and keystreams. Each is [hold]ed as it is
 * computed, and all are overwritten when the step ends, whether it succeeds, fails or is cancelled (RFC 9528 §9.8:
 * they "MUST be deleted after key derivation is completed"). A state that needs one later keeps a copy.
 */
internal class StepSecrets {
    private val held = mutableListOf<ByteArray>()

    /** Returns [secret], which is overwritten at the end of the step. */
    fun hold(secret: ByteArray): ByteArray = secret.also { held += it }

    fun wipe(): Unit = held.forEach { wipeAll(it) }
}
