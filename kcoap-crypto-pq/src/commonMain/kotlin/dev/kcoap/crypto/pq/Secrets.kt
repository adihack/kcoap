package dev.kcoap.crypto.pq

import dev.kcoap.common.wipe
import dev.kcoap.crypto.KeccakSponge
import dev.kcoap.crypto.SoftwarePrivateKey
import kotlin.concurrent.Volatile

/** The coefficients of a polynomial, in ML-KEM and in ML-DSA. */
internal const val N = 256

/**
 * The buffers of one operation that hold a secret or a value computed from one. [withSecrets] overwrites them all when
 * the operation is over, as FIPS 203 §3.3 and FIPS 204 §3.6.3 ask.
 */
internal class Secrets {
    // Not private, so that a test can look at what an operation took and at what is left in it.
    val bytes = mutableListOf<ByteArray>()
    val numbers = mutableListOf<IntArray>()
    val sponges = mutableListOf<KeccakSponge>()

    /**
     * A mask, all ones or all zeros, for a loop that selects one of two buffers with it. In a local variable LLVM found
     * out that there are only these two and wrote two loops, with a branch between them on the secret behind the mask.
     * It has to read a volatile field again each time, and can assume nothing about its value.
     */
    @Volatile
    var mask: Int = 0

    fun bytes(size: Int): ByteArray = ByteArray(size).also { bytes += it }

    /** A copy of the raw private key. */
    fun materialOf(key: SoftwarePrivateKey): ByteArray = key.encoded().also { bytes += it }

    fun numbers(size: Int): IntArray = IntArray(size).also { numbers += it }

    fun polynomial(): IntArray = numbers(N)

    fun polynomials(count: Int): Array<IntArray> = Array(count) { polynomial() }

    /** Has [sponge] wiped at the end, too. */
    fun sponge(sponge: KeccakSponge): KeccakSponge = sponge.also { sponges += it }

    fun wipe() {
        bytes.forEach { it.wipe() }
        numbers.forEach { it.fill(0) }
        sponges.forEach { it.wipe() }
        mask = 0
    }
}

/** Runs [block] and wipes the buffers it took from [secrets], also when it fails. */
internal inline fun <T> withSecrets(secrets: Secrets = Secrets(), block: (Secrets) -> T): T {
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
