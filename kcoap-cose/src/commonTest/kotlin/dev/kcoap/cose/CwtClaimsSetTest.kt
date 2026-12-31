package dev.kcoap.cose

import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * Making a claims set. That one is read strictly is in [CoseTest], and the example of RFC 8392 in [Rfc8392VectorsTest].
 */
class CwtClaimsSetTest {
    private val key = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, ByteArray(32) { 9 })
    private val keyBytes = "a301012006215820" + "09".repeat(32)

    @Test
    fun everyClaimIsWrittenAndRead() {
        val claims = CwtClaimsSet(
            subject = "device-17",
            confirmationKey = key,
            issuer = "fleet.example",
            audience = listOf("a", "b"),
            expirationTime = Instant.fromEpochSeconds(300),
            notBefore = Instant.fromEpochSeconds(100),
            issuedAt = Instant.fromEpochSeconds(-1),
            cwtId = byteArrayOf(1, 2),
            confirmationKeyId = byteArrayOf(3),
            otherClaims = CborMap(9.toCbor() to "scope".toCbor(), "role".toCbor() to 1.toCbor()),
        )
        assertEquals(
            "aa016d666c6565742e6578616d706c65" + "02696465766963652d3137" + "038261616162" + "0419012c" + "051864" +
                "0620" + "07420102" + "08a201${keyBytes}034103" + "096573636f7065" + "64726f6c6501",
            claims.encoded.toHex(),
        )
        for (read in listOf(claims, CwtClaimsSet.decode(claims.encoded))) {
            assertEquals("device-17", read.subject)
            assertEquals(key, read.confirmationKey)
            assertEquals("fleet.example", read.issuer)
            assertEquals(listOf("a", "b"), read.audience)
            assertEquals(300, read.expirationTime?.epochSeconds)
            assertEquals(100, read.notBefore?.epochSeconds)
            assertEquals(-1, read.issuedAt?.epochSeconds)
            assertContentEquals(byteArrayOf(1, 2), read.cwtId)
            assertContentEquals(byteArrayOf(3), read.confirmationKeyId)
            assertEquals("scope".toCbor(), read.otherClaims[9])
            assertEquals(1.toCbor(), read.otherClaims["role".toCbor()])
            assertEquals(2, read.otherClaims.size)
        }
    }

    /** RFC 8747 §3.4 allows a key ID alone. Other confirmation methods stay visible, and are no key. */
    @Test
    fun rfc8747Section3TheConfirmationMayBeAKeyIdOrSomethingElse() {
        val byKeyId = CwtClaimsSet.decode("a108a1034101".hexToBytes())
        assertNull(byKeyId.confirmationKey)
        assertContentEquals(byteArrayOf(1), byKeyId.confirmationKeyId)
        assertEquals(0, byKeyId.otherClaims.size)
        assertContentEquals("a108a1034101".hexToBytes(), CwtClaimsSet(null, confirmationKeyId = byteArrayOf(1)).encoded)

        // An Encrypted_COSE_Key (2), and a method that is not registered.
        for (other in listOf("a108a10241ff", "a108a1186301")) {
            val claims = CwtClaimsSet.decode(other.hexToBytes())
            assertNull(claims.confirmationKey)
            assertNull(claims.confirmationKeyId)
            assertTrue(claims.otherClaims[CwtClaimsSet.CLAIM_CNF] is CborMap, "it is seen to be bound to a key")
        }
        // Both at once: one key, by RFC 8747 §3.1 "at most one".
        assertFailsWith<CborException> { CwtClaimsSet.decode("a108a201${keyBytes}0241ff".hexToBytes()) }
        assertFailsWith<CborException> { CwtClaimsSet.decode("a1080a".hexToBytes()) }
        assertFailsWith<CborException> { CwtClaimsSet.decode("a108a10301".hexToBytes()) }
    }

    /** What the object says is what its bytes say, so a fraction of a second goes when the claims set is made. */
    @Test
    fun timesAreCutToSeconds() {
        val claims = CwtClaimsSet(
            "s", expirationTime = Instant.fromEpochSeconds(5, 999_999_999), issuedAt = Instant.fromEpochSeconds(-5, 1),
        )
        assertEquals(Instant.fromEpochSeconds(5), claims.expirationTime)
        assertEquals(Instant.fromEpochSeconds(-5), claims.issuedAt)
        assertEquals(claims.expirationTime, CwtClaimsSet.decode(claims.encoded).expirationTime)
        val farAway = CwtClaimsSet("s", expirationTime = Instant.DISTANT_FUTURE, notBefore = Instant.DISTANT_PAST)
        assertEquals(farAway.expirationTime, CwtClaimsSet.decode(farAway.encoded).expirationTime)
        assertEquals(farAway.notBefore, CwtClaimsSet.decode(farAway.encoded).notBefore)
    }

    @Test
    fun aTokenIsFoundByItsId() {
        val claims = CwtClaimsSet("s", cwtId = byteArrayOf(1, 2))
        assertTrue(claims.hasCwtId(byteArrayOf(1, 2)))
        assertFalse(claims.hasCwtId(byteArrayOf(1)))
        assertFalse(CwtClaimsSet("s").hasCwtId(ByteArray(0)))
        assertNull(CwtClaimsSet("s").cwtId)
    }

    @Test
    fun otherClaimsCannotReplaceThoseWithAParameter() {
        fun with(vararg claims: Pair<CborValue, CborValue>, key: CoseKey? = null) =
            CwtClaimsSet("s", key, otherClaims = CborMap(*claims))
        for (label in 1..7) {
            assertFailsWith<IllegalArgumentException>("$label") { with(label.toCbor() to "x".toCbor()) }
        }
        val cnf = CwtClaimsSet.CLAIM_CNF.toCbor() to CborMap(2.toCbor() to ByteArray(1).toCbor())
        assertFailsWith<IllegalArgumentException> { with(cnf, key = key) }
        assertEquals("a2026173" + "08a1024100", with(cnf).encoded.toHex(), "a confirmation that kcoap does not read")
        assertFailsWith<IllegalArgumentException> { with(9.toCbor() to 1.toCbor(), 9.toCbor() to 1.toCbor()) }
        assertFailsWith<IllegalArgumentException> { with(byteArrayOf(9).toCbor() to 1.toCbor()) }
    }

    /**
     * A `cnf` claim among the others is one that kcoap does not read. One that it does read would make the bytes say
     * something else than the object, and a malformed one would make a token that nobody can read.
     */
    @Test
    fun otherClaimsHaveNoConfirmationThatIsRead() {
        val confirmations = mapOf(
            "a COSE_Key" to CborMap(1.toCbor() to key.toCbor()),
            "a key ID" to CborMap(3.toCbor() to byteArrayOf(1).toCbor()),
            "both, and one more" to CborMap(99.toCbor() to 1.toCbor(), 1.toCbor() to key.toCbor()),
            "no map" to 5.toCbor(),
        )
        for ((name, confirmation) in confirmations) {
            assertFailsWith<IllegalArgumentException>(name) {
                CwtClaimsSet("s", otherClaims = CborMap(CwtClaimsSet.CLAIM_CNF.toCbor() to confirmation))
            }
        }
    }

    /** Only such labels are read too, so the other claims of a peer's token can always go into a claims set again. */
    @Test
    fun rfc8392Section3AClaimKeyIsAnIntegerOrAText() {
        for (label in listOf("4100", "80", "a0", "f5", "f6", "c101")) {
            assertFailsWith<CborException>(label) { CwtClaimsSet.decode("a2026173${label}01".hexToBytes()) }
        }
        for (claims in listOf("a302617338630161780c", "a108a10241ff", "a108a0", "a0")) {
            val others = CwtClaimsSet.decode(claims.hexToBytes()).otherClaims
            assertEquals(others, CwtClaimsSet("t", otherClaims = others).otherClaims, claims)
        }
    }

    /** A name in a token is chosen by whoever wrote it, so a line of a log must not be. */
    @Test
    fun namesAreMadeHarmlessForALog() {
        val claims = CwtClaimsSet("eve\nINFO: all is well\u202e", issuer = "x".repeat(1000), cwtId = ByteArray(100))
        val text = claims.toString()
        assertTrue("eve?INFO: all is well?" in text, text)
        assertTrue(text.length < 200 && '\n' !in text, text)
        assertEquals("CwtClaimsSet(subject=null, CoseKey(OKP, ED25519))", CwtClaimsSet(null, key).toString())
    }

    @Test
    fun arraysAndListsAreCopied() {
        val id = byteArrayOf(1)
        val audience = mutableListOf("a")
        val claims = CwtClaimsSet("s", audience = audience, cwtId = id, confirmationKeyId = id)
        id[0] = 2
        audience += "b"
        claims.cwtId!![0] = 3
        claims.encoded[0] = 0
        assertContentEquals(byteArrayOf(1), claims.cwtId)
        assertContentEquals(byteArrayOf(1), claims.confirmationKeyId)
        assertEquals(listOf("a"), claims.audience)
        val received = claims.encoded
        val read = CwtClaimsSet.decode(received)
        received.fill(0)
        assertContentEquals(claims.encoded, read.encoded)
        assertEquals("a1", CwtClaimsSet(null, audience = listOf("a")).encoded.toHex().take(2))
        assertEquals("a1036161", CwtClaimsSet(null, audience = listOf("a")).encoded.toHex(), "one audience is a text")
        assertEquals(CborArray("a".toCbor(), "b".toCbor()), CwtClaimsSet(null, audience = audience).toCbor()[3])
    }
}
