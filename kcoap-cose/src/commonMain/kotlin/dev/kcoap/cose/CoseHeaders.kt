package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborInt
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborStrictness
import dev.kcoap.cbor.CborText
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.asMap
import dev.kcoap.cbor.toCbor
import dev.kcoap.cose.CoseException.Reason

/**
 * The header parameters of a COSE message (RFC 9052 §3) in their two buckets. The signature, MAC or tag covers the
 * [protected] ones. The [unprotected] ones can be changed by anybody the message passes, so nothing may be decided by
 * them alone.
 *
 * Labels are those of [CoseHeader], or others that an application agrees on:
 *
 * ```
 * val headers = CoseHeaders(
 *     protected = CborMap(CoseHeader.CONTENT_TYPE.toCbor() to 60.toCbor()),
 *     unprotected = CborMap(CoseHeader.KID.toCbor() to "issuer-1".encodeToByteArray().toCbor()),
 * )
 * ```
 *
 * The rules of RFC 9052 §3 hold for every instance: a label is an integer or a text and there once, in one bucket or
 * the other; `crit` is protected, names at least one parameter and only protected ones; there is an IV or a Partial IV,
 * not both; and the parameters of §3.1 have the types it gives them.
 *
 * @throws IllegalArgumentException when they do not. In a message that is decoded it is a [CborException].
 */
public class CoseHeaders(protected: CborMap = CborMap(), unprotected: CborMap = CborMap()) {
    /** The parameters that the message authenticates, in the order they are encoded in. */
    public val protected: CborMap = CborMap(protected.entries.toList())

    /** The parameters that nothing authenticates. */
    public val unprotected: CborMap = CborMap(unprotected.entries.toList())

    init {
        problemOf(this.protected, this.unprotected)?.let { throw IllegalArgumentException("$it (RFC 9052 §3)") }
    }

    /** The parameter with [label], from whichever bucket has it. */
    public operator fun get(label: Long): CborValue? = protected[label] ?: unprotected[label]

    /**
     * The `alg` parameter, when it is protected. An unprotected one is not looked at: somebody on the way could have
     * exchanged it, so RFC 9052 §3.1 wants it authenticated, and kcoap accepts no message without.
     */
    public val algorithm: CborValue? get() = protected[CoseHeader.ALG]

    /** The `kid` parameter: a hint which key to try, which is neither unique nor a secret (RFC 9052 §3.1). */
    public val keyId: ByteArray? get() = bytes(CoseHeader.KID)

    internal fun bytes(label: Long): ByteArray? = (get(label) as? CborBytes)?.bytes

    /** What enters the message and the structures: an empty map is an empty string there (RFC 9052 §3, §4.4). */
    internal fun encodeProtected(): ByteArray = if (protected.size == 0) ByteArray(0) else protected.encode()

    /**
     * These headers with `alg` as the first protected one.
     *
     * @throws IllegalArgumentException when they name another one, or name it unprotected.
     */
    internal fun withAlgorithm(coseId: Int, vararg otherIds: Int): CoseHeaders {
        val named = algorithm
        if (named == null) return CoseHeaders(CborMap(listOf(ALG to coseId.toCbor()) + protected.entries), unprotected)
        require(named == coseId.toCbor() || otherIds.any { named == it.toCbor() }) {
            "The headers name the algorithm $named, and the key is for $coseId"
        }
        return this
    }

    /**
     * Checks that the message names the one algorithm of the key it is checked with, by one of [coseIds]. So whoever
     * made the message does not choose how it is checked.
     */
    internal fun requireAlgorithm(vararg coseIds: Int) {
        val named = algorithm
            ?: throw CoseException(Reason.ALGORITHM, "The message names no algorithm in its protected bucket")
        if (coseIds.none { named == it.toCbor() }) {
            val name = (named as? CborInt)?.toString() ?: "one named by a text"
            throw CoseException(Reason.ALGORITHM, "The message is for algorithm $name, the key for ${coseIds.first()}")
        }
    }

    /**
     * Checks `crit` (RFC 9052 §3.1): kcoap processes the parameters of that section, the caller those of [understood].
     */
    internal fun requireUnderstood(understood: Set<CborValue>) {
        val critical = (protected[CoseHeader.CRIT] as? CborArray)?.items ?: return
        val unknown = critical.firstOrNull { it !in COMMON_LABELS && it !in understood } ?: return
        val name = (unknown as? CborInt)?.toString() ?: "with a text as its label"
        throw CoseException(Reason.CRITICAL_HEADER, "The critical header parameter $name is not understood")
    }

    /** The labels, since a value may be long, and is the peer's. */
    override fun toString(): String = "CoseHeaders(protected=${labels(protected)}, unprotected=${labels(unprotected)})"

    private fun labels(map: CborMap): String = map.entries.joinToString(limit = 8, prefix = "[", postfix = "]") {
        (it.first as? CborInt)?.toString() ?: "text"
    }

    internal companion object {
        private val ALG = CoseHeader.ALG.toCbor()

        /** The parameters of RFC 9052 §3.1, which every implementation understands, so `crit` need not name them. */
        private val COMMON_LABELS: Set<CborValue> =
            (CoseHeader.ALG..CoseHeader.PARTIAL_IV).mapTo(HashSet()) { it.toCbor() }

        /** The headers of a received message, whose protected bucket is [protected]. */
        fun decode(protected: ByteArray, unprotected: CborMap): CoseHeaders {
            // "Recipients MUST accept both a zero-length byte string and a zero-length map" (RFC 9052 §3).
            val map = if (protected.isEmpty()) {
                CborMap()
            } else {
                Cbor.decode(protected, CborStrictness.STRICT, CoseMessage.MAX_ITEMS).asMap()
            }
            problemOf(map, unprotected)?.let { throw CborException(it) }
            return CoseHeaders(map, unprotected)
        }

        /** Which rule of RFC 9052 §3 the buckets break, or null. */
        private fun problemOf(protected: CborMap, unprotected: CborMap): String? {
            val labels = (protected.entries + unprotected.entries).map { it.first }
            if (labels.any { it !is CborInt && it !is CborText }) return "A header label is no integer and no text"
            if (labels.toSet().size != labels.size) return "A header label is there twice"
            return typeProblemOf(protected) ?: typeProblemOf(unprotected) ?: when {
                unprotected[CoseHeader.CRIT] != null -> "crit is not in the protected bucket"
                protected[CoseHeader.CRIT].let { it != null && !isCriticalList(it, protected) } ->
                    "crit is no list of protected header parameters"
                CoseHeader.IV.toCbor() in labels && CoseHeader.PARTIAL_IV.toCbor() in labels ->
                    "IV and Partial IV together"
                else -> null
            }
        }

        private fun isCriticalList(value: CborValue, protected: CborMap): Boolean {
            val present = protected.entries.mapTo(HashSet()) { it.first }
            return value is CborArray && value.size > 0 && value.items.all { it in present }
        }

        /** RFC 9052 §3.1, Table 3. */
        private fun typeProblemOf(bucket: CborMap): String? {
            for ((label, value) in bucket.entries) {
                val isRight = when ((label as? CborInt)?.value) {
                    CoseHeader.ALG -> value is CborInt || value is CborText
                    CoseHeader.CONTENT_TYPE -> value is CborText || (value is CborInt && value.value >= 0)
                    CoseHeader.KID, CoseHeader.IV, CoseHeader.PARTIAL_IV -> value is CborBytes
                    else -> true
                }
                if (!isRight) return "Header parameter $label has a value of the wrong type"
            }
            return null
        }
    }
}
