package dev.kcoap.crypto.pq

import dev.kcoap.common.wipe
import dev.kcoap.crypto.KeccakSponge

/** The coefficients of a polynomial, in ML-KEM and in ML-DSA. */
internal const val N = 256

/**
 * The buffers of one operation that hold a secret or a value computed from one. [withSecrets] overwrites them all when
 * the operation is over, as FIPS 203 §3.3 and FIPS 204 §3.6.3 ask.
 */
internal class Secrets {
    private val bytes = mutableListOf<ByteArray>()
    private val numbers = mutableListOf<IntArray>()
    private val sponges = mutableListOf<KeccakSponge>()

    fun bytes(size: Int): ByteArray = ByteArray(size).also { bytes += it }

    fun numbers(size: Int): IntArray = IntArray(size).also { numbers += it }

    fun polynomial(): IntArray = numbers(N)

    fun polynomials(count: Int): Array<IntArray> = Array(count) { polynomial() }

    /** Has [sponge] wiped at the end, too. */
    fun sponge(sponge: KeccakSponge): KeccakSponge = sponge.also { sponges += it }

    fun wipe() {
        bytes.forEach { it.wipe() }
        numbers.forEach { it.fill(0) }
        sponges.forEach { it.wipe() }
    }
}

/** Runs [block] and wipes the buffers it took from [Secrets], also when it fails. */
internal inline fun <T> withSecrets(block: (Secrets) -> T): T {
    val secrets = Secrets()
    try {
        return block(secrets)
    } finally {
        secrets.wipe()
    }
}

/** Absorbs [input] and fills [output], with a sponge that is as new and is so again afterwards. */
internal fun KeccakSponge.hash(vararg input: ByteArray, output: ByteArray) {
    for (part in input) absorb(part)
    squeeze(output)
    wipe()
}
