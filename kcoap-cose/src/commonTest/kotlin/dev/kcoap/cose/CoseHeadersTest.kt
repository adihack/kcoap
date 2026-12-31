package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.CborWriter
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.cose.CoseException.Reason
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The rules of RFC 9052 §3 for the two header buckets, which hold for a message that is read and one that is made. */
class CoseHeadersTest {
    private val alg = CoseHeader.ALG.toCbor() to (-7).toCbor()
    private val kid = CoseHeader.KID.toCbor() to byteArrayOf(1).toCbor()
    private val iv = CoseHeader.IV.toCbor() to ByteArray(13).toCbor()
    private val partialIv = CoseHeader.PARTIAL_IV.toCbor() to byteArrayOf(1).toCbor()
    private val own = 99.toCbor() to 1.toCbor()

    private fun crit(vararg labels: CborValue) = CoseHeader.CRIT.toCbor() to CborArray(labels.toList())

    /** A COSE_Sign1 with the protected bucket as it is given, which need not be one that kcoap would write. */
    private fun message(protected: ByteArray, unprotected: CborMap = CborMap()): ByteArray = CborWriter()
        .writeArrayHeader(4).writeBytes(protected).write(unprotected)
        .writeBytes(byteArrayOf(1)).writeBytes(ByteArray(64))
        .toByteArray()

    private fun encoded(map: CborMap) = map.encode()

    @Test
    fun parametersAreFoundInEitherBucket() {
        val headers = CoseHeaders(CborMap(alg), CborMap(kid, own))
        assertEquals((-7).toCbor(), headers.algorithm)
        assertEquals("01", headers.keyId!!.toHex())
        assertEquals(1.toCbor(), headers[99])
        assertNull(headers[CoseHeader.IV])
        assertEquals("CoseHeaders(protected=[1], unprotected=[4, 99])", headers.toString())
        assertNull(CoseHeaders(unprotected = CborMap(alg)).algorithm, "an unprotected algorithm is not one")
        assertNull(CoseHeaders().keyId)
    }

    @Test
    fun rfc9052Section3BrokenHeadersAreRefusedOnBothWays() {
        val cases = mapOf(
            "twice in the protected bucket" to (CborMap(alg, alg) to CborMap()),
            "twice in the unprotected bucket" to (CborMap(alg) to CborMap(own, own)),
            "in both buckets" to (CborMap(alg, kid) to CborMap(kid)),
            "a label that is a byte string" to (CborMap(byteArrayOf(1).toCbor() to 1.toCbor()) to CborMap()),
            "IV and Partial IV" to (CborMap(alg) to CborMap(iv, partialIv)),
            "IV and Partial IV in different buckets" to (CborMap(alg, iv) to CborMap(partialIv)),
            "crit unprotected" to (CborMap(alg) to CborMap(crit(1.toCbor()))),
            "crit empty" to (CborMap(alg, crit()) to CborMap()),
            "crit no array" to (CborMap(alg, CoseHeader.CRIT.toCbor() to 1.toCbor()) to CborMap()),
            "crit names a parameter that is missing" to (CborMap(alg, crit(99.toCbor())) to CborMap()),
            "crit names an unprotected parameter" to (CborMap(alg, crit(99.toCbor())) to CborMap(own)),
            "alg a byte string" to (CborMap(CoseHeader.ALG.toCbor() to byteArrayOf(1).toCbor()) to CborMap()),
            "a negative content type" to (CborMap(CoseHeader.CONTENT_TYPE.toCbor() to (-1).toCbor()) to CborMap()),
            "kid an integer" to (CborMap() to CborMap(CoseHeader.KID.toCbor() to 1.toCbor())),
            "IV a text" to (CborMap() to CborMap(CoseHeader.IV.toCbor() to "iv".toCbor())),
        )
        for ((name, buckets) in cases) {
            val (protected, unprotected) = buckets
            assertFailsWith<IllegalArgumentException>(name) { CoseHeaders(protected, unprotected) }
            assertFailsWith<CborException>(name) { CoseSign1.decode(message(encoded(protected), unprotected)) }
        }
    }

    /** RFC 9052 §3: an empty bucket is sent as an empty string and read as that or as an empty map. */
    @Test
    fun rfc9052Section3AnEmptyProtectedBucketHasTwoEncodings() {
        for (empty in listOf(ByteArray(0), encoded(CborMap()))) {
            val read = CoseSign1.decode(message(empty))
            assertEquals(0, read.headers.protected.size)
            assertEquals(0, read.headers.encodeProtected().size, "what enters the structures")
            assertEquals(message(ByteArray(0)).toHex(), read.encode(isTagged = false).toHex())
        }
    }

    @Test
    fun rfc9052Section3TheProtectedBucketIsReadStrictly() {
        for (protected in listOf("a1180126", "a10126a1", "80", "26")) {
            val bytes = message(protected.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
            assertFailsWith<CborException>(protected) { CoseSign1.decode(bytes) }
        }
        val large = encoded(CborMap(alg, 99.toCbor() to CborArray(List(2000) { 0.toCbor() })))
        assertTrue("More than" in assertFailsWith<CborException> { CoseSign1.decode(message(large)) }.message!!)
    }

    /** The number of items is bounded in the whole message, since nobody has authenticated its sender yet. */
    @Test
    fun aMessageOfVeryManyItemsIsNotRead() {
        fun with(items: Int) = CborMap(99.toCbor() to CborArray(List(items) { 0.toCbor() }))
        assertEquals(500, (CoseSign1.decode(message(encoded(CborMap(alg)), with(500))).headers[99] as CborArray).size)
        val large = message(encoded(CborMap(alg)), with(2000))
        for (decode in listOf<(ByteArray) -> Any>({ CoseSign1.decode(it) }, { CoseMac0.decode(it) })) {
            assertTrue("More than" in assertFailsWith<CborException> { decode(large) }.message!!)
        }
    }

    /**
     * What another implementation may send, and kcoap reads none of it: RFC 9052 §9 asks for one encoding of the
     * structures that are signed, and leaves the encoding of the message open. The last one is a countersignature
     * marked as critical, which §3.1 wants every new implementation to understand.
     */
    @Test
    fun rfc9052Section9SomeConformantMessagesAreRefused() {
        fun message(protected: String = "43a10126", unprotected: String = "a0", payload: String = "4101") =
            "84$protected$unprotected${payload}5840${"00".repeat(64)}"
        CoseSign1.decode(message().hexToBytes())
        val cases = mapOf(
            "a length in a longer form" to message(payload = "580101"),
            "an algorithm in a longer form" to message(protected = "44a1013806"),
            "an array without a length" to message().replaceRange(0, 2, "9f") + "ff",
            "a map without a length" to message(unprotected = "bfff"),
            "a floating-point parameter that nobody asked for" to message(unprotected = "a11863f93e00"),
            "an integer beyond 2^63 - 1 as one" to message(protected = "4ca118631bffffffffffffffff"),
        )
        for ((name, bytes) in cases) assertFailsWith<CborException>(name) { CoseSign1.decode(bytes.hexToBytes()) }

        val countersigned = message(protected = "48a3012602810707f6").hexToBytes()
        val failure = assertFailsWith<CoseException> { CoseSign1.decode(countersigned) }
        assertEquals(Reason.CRITICAL_HEADER, failure.reason)
        CoseSign1.decode(countersigned, understood = setOf(7.toCbor()))
    }

    /** RFC 9052 §3.1: `crit` names what "an application that is processing a message is required to understand". */
    @Test
    fun rfc9052Section3_1ACriticalParameterHasToBeUnderstood() {
        val text = "private".toCbor()
        val critical = crit(CoseHeader.ALG.toCbor(), 99.toCbor(), text)
        val bytes = message(encoded(CborMap(alg, own, text to 1.toCbor(), critical)))
        val failure = assertFailsWith<CoseException> { CoseSign1.decode(bytes) }
        assertEquals(Reason.CRITICAL_HEADER, failure.reason)
        assertEquals("The critical header parameter 99 is not understood", failure.message)
        val second = assertFailsWith<CoseException> { CoseSign1.decode(bytes, understood = setOf(99.toCbor())) }
        assertTrue("private" !in second.message!!, "text of the peer's is not quoted: ${second.message}")
        assertEquals(1.toCbor(), CoseSign1.decode(bytes, understood = setOf(99.toCbor(), text)).headers[99])
        assertFailsWith<CoseException> { CoseMac0.decode(bytes, understood = setOf(text)) }
        val encrypted = CborArray((Cbor.decode(bytes) as CborArray).items.take(3)).encode()
        val third = assertFailsWith<CoseException> { CoseEncrypt0.decode(encrypted, understood = setOf(text)) }
        assertEquals(Reason.CRITICAL_HEADER, third.reason)
        CoseEncrypt0.decode(encrypted, understood = setOf(99.toCbor(), text))

        val onlyCommon = message(encoded(CborMap(alg, crit(CoseHeader.ALG.toCbor()))))
        assertEquals((-7).toCbor(), CoseSign1.decode(onlyCommon).headers.algorithm)
        val notCritical = message(encoded(CborMap(alg, own)))
        assertEquals(1.toCbor(), CoseSign1.decode(notCritical).headers[99], "unknown and not critical")
    }

    @Test
    fun onlyAMessageOfTheRightTypeAndShapeIsRead() {
        val bytes = message(encoded(CborMap(alg)))
        for (tag in listOf(CoseMac0.TAG, CoseEncrypt0.TAG, 98L, 61L)) {
            val tagged = CborWriter().writeTag(tag).toByteArray() + bytes
            assertFailsWith<CborException>("$tag") { CoseSign1.decode(tagged) }
        }
        assertFailsWith<CborException>("tagged twice") {
            CoseSign1.decode(CborWriter().writeTag(CoseSign1.TAG).writeTag(CoseSign1.TAG).toByteArray() + bytes)
        }
        assertFailsWith<CborException>("four items") { CoseEncrypt0.decode(bytes) }
        assertFailsWith<CborException>("more behind it") { CoseSign1.decode(bytes + 0) }
        val withText = CborArray(ByteArray(0).toCbor(), CborMap(), "text".toCbor(), ByteArray(64).toCbor()).encode()
        assertFailsWith<CborException>("the payload a text") { CoseSign1.decode(withText) }
        for (cut in bytes.indices) assertFailsWith<CborException>("$cut") { CoseSign1.decode(bytes.copyOf(cut)) }
    }
}
