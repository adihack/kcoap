package dev.kcoap.cose

import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborInt
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.asInt
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

class CoseTest {
    /** RFC 8613 Appendix C.4: the AAD is the Enc_structure over the aad_array. */
    @Test
    fun encStructureMatchesOscoreAad() {
        val aadArray = "8501810a40411440".hexToBytes()
        assertEquals(
            "8368456e63727970743040488501810a40411440",
            CoseStructures.encStructure(protected = ByteArray(0), externalAad = aadArray).toHex(),
        )
    }

    @Test
    fun sigStructureLayout() {
        val encoded = CoseStructures.sigStructure("a10127".hexToBytes(), "aa".hexToBytes(), "bbcc".hexToBytes())
        // ["Signature1", h'a10127', h'aa', h'bbcc']
        assertEquals("846a5369676e61747572653143a1012741aa42bbcc", encoded.toHex())
    }

    @Test
    fun ec2KeyRoundTripsAndExportsSec1() {
        val key = CoseKey(CoseKeyType.EC2, CoseCurve.P_256, x = ByteArray(32) { 1 }, y = ByteArray(32) { 2 }, kid = byteArrayOf(0x32))
        val decoded = CoseKey.fromCbor(key.toCbor())
        assertEquals(key, decoded)
        assertEquals(65, decoded.rawPublicKey().size)
        assertEquals(0x04, decoded.rawPublicKey()[0].toInt())
        assertContentEquals(byteArrayOf(0x32), decoded.kid)
        assertEquals("CoseKey(EC2, P_256, kid=32)", key.toString())
        // Map order kty, kid, crv, x, y as in RFC 9529.
        assertEquals(listOf(1L, 2L, -1L, -2L, -3L), key.toCbor().entries.map { (it.first as CborInt).value })
    }

    @Test
    fun okpAndAkpKeys() {
        val okp = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, x = ByteArray(32) { 7 })
        assertContentEquals(ByteArray(32) { 7 }, okp.rawPublicKey())
        assertNull(okp.y)
        assertNull(okp.kid)
        val akp = CoseKey(CoseKeyType.AKP, curve = null, x = ByteArray(1312), algorithm = -48)
        assertEquals(akp, CoseKey.fromCbor(akp.toCbor()))
        assertEquals(-48, CoseKey.fromCbor(akp.toCbor()).algorithm)
        // RFC 9964 §3: { 1: 7 (AKP), 3: -48 (ML-DSA-44), -1: pub }
        assertEquals(listOf(1L, 3L, -1L), akp.toCbor().entries.map { (it.first as CborInt).value })
        assertFailsWith<CborException> { CoseKey.fromCbor(CborMap(1.toCbor() to 7.toCbor(), 3.toCbor() to (-48).toCbor())) }
        assertFailsWith<CborException> { CoseKey.fromCbor(CborMap(1.toCbor() to 7.toCbor(), (-1).toCbor() to ByteArray(4).toCbor())) }
        assertNotEquals(okp, akp)
    }

    /**
     * RFC 9053 §7.1: "Applications MUST check that the curve and the key type are consistent". The whole point of a P-256
     * key would fit into the x of an OKP key, which then verified ES256 signatures.
     */
    @Test
    fun rfc9053Section7_1AKeyIsOnACurveOfItsType() {
        for (curve in CoseCurve.entries) {
            val raw = ByteArray(curve.keyType.publicKeyLength) { 9 }
            val isEc2 = curve == CoseCurve.P_256 || curve == CoseCurve.P_384
            val failure = assertFailsWith<IllegalArgumentException>("$curve") {
                if (isEc2) CoseKey(CoseKeyType.OKP, curve, raw) else CoseKey(CoseKeyType.EC2, curve, raw, raw)
            }
            assertTrue("$curve" in failure.message!!, failure.message)
        }
    }

    @Test
    fun invalidKeys() {
        assertFailsWith<IllegalArgumentException> { CoseKey(CoseKeyType.EC2, CoseCurve.P_256, ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { CoseKey(CoseKeyType.OKP, CoseCurve.X25519, ByteArray(32), ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { CoseKey(CoseKeyType.AKP, CoseCurve.X25519, ByteArray(32), algorithm = -48) }
        assertFailsWith<CborException> { CoseKey.fromCbor(CborMap(1.toCbor() to 99.toCbor())) }
        assertFailsWith<CborException> { CoseKey.fromCbor(CborMap(1.toCbor() to 1.toCbor(), (-1).toCbor() to 99.toCbor())) }
        assertFailsWith<CborException> { CoseKey.fromCbor(CborMap(1.toCbor() to 1.toCbor(), (-1).toCbor() to 4.toCbor())) }
        assertFailsWith<CborException> {
            CoseKey.fromCbor(
                CborMap(1.toCbor() to 2.toCbor(), (-1).toCbor() to 1.toCbor(), (-2).toCbor() to ByteArray(32).toCbor(), (-3).toCbor() to "y".toCbor()),
            )
        }
        assertEquals(CoseKeyType.EC2, CoseKeyType.fromValue(2))
        assertEquals(CoseCurve.X25519, CoseCurve.fromValue(4))
    }

    /**
     * RFC 9053 §7.1.1 and §7.2: an EC2 key needs crv and y, an OKP key crv and no y. A map without them is
     * not a COSE_Key kcoap supports, and fromCbor says so with a CborException, never an
     * IllegalArgumentException from the constructor.
     */
    @Test
    fun rfc9053Section7KeysWithoutTheirParametersAreCborErrors() {
        val x = (-2).toCbor() to ByteArray(32).toCbor()
        val y = (-3).toCbor() to ByteArray(32).toCbor()
        val ec2 = 1.toCbor() to 2.toCbor()
        val okp = 1.toCbor() to 1.toCbor()
        val p256 = (-1).toCbor() to 1.toCbor()
        val x25519 = (-1).toCbor() to 4.toCbor()
        val cases = mapOf(
            "EC2 COSE_Key without y" to CborMap(ec2, p256, x),
            "EC2 COSE_Key without crv" to CborMap(ec2, x, y),
            "OKP COSE_Key with y" to CborMap(okp, x25519, x, y),
            "OKP COSE_Key without crv" to CborMap(okp, x),
        )
        for ((diagnostic, map) in cases) {
            assertEquals(diagnostic, assertFailsWith<CborException>(diagnostic) { CoseKey.fromCbor(map) }.message)
        }
        val complete = CoseKey(CoseKeyType.EC2, CoseCurve.P_256, ByteArray(32), ByteArray(32))
        assertEquals(complete, CoseKey.fromCbor(CborMap(ec2, p256, x, y)))
    }

    /**
     * RFC 9053 §7.1.1: y as a sign bit, `true` for an odd y. The RFC 9529 §3.4 key PK_R has an even y, so
     * `false` gives it back, and `true` the other point with the same x.
     */
    @Test
    fun rfc9053Section7_1_1SignBitsExpandToTheCoordinate() {
        val x = "bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f0"
        val y = "4519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072"
        fun key(curve: Int, x: String, y: CborValue, kty: Int = 2) = CoseKey.fromCbor(
            CborMap(1.toCbor() to kty.toCbor(), (-1).toCbor() to curve.toCbor(), (-2).toCbor() to x.hexToBytes().toCbor(), (-3).toCbor() to y),
        )
        val even = key(1, x, false.toCbor())
        assertEquals(y, even.y!!.toHex())
        assertEquals("04$x$y", even.rawPublicKey().toHex())
        assertEquals(key(1, x, y.hexToBytes().toCbor()), even, "the same key as with the coordinate")
        val odd = key(1, x, true.toCbor())
        assertEquals(1, odd.y!!.last().toInt() and 1)
        // P-384: the base point of SEC 2 v2 §2.5.1, whose y is odd.
        val gx = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
        val gy = "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
        assertEquals(gy, key(2, gx, true.toCbor()).y!!.toHex())

        val notOnTheCurve = "00".repeat(31) + "01"
        assertFailsWith<CborException> { key(1, notOnTheCurve, true.toCbor()) }
        assertFailsWith<CborException> { key(1, "00".repeat(31), true.toCbor()) }
        assertFailsWith<CborException> { key(4, x, true.toCbor()) }
        assertFailsWith<CborException> { key(4, x, true.toCbor(), kty = 1) }
    }

    /**
     * RFC 9053 §7: a key whose curve does not belong to its type, or whose coordinates do not have the curve's length,
     * is refused. Octets moved between x and y would otherwise give another point of the right total length.
     */
    @Test
    fun rfc9053Section7KeysAreCheckedAgainstTheirCurve() {
        fun key(kty: Int, crv: Int, x: Int, y: Int?) = CborMap(
            listOfNotNull(
                1.toCbor() to kty.toCbor(),
                (-1).toCbor() to crv.toCbor(),
                (-2).toCbor() to ByteArray(x).toCbor(),
                y?.let { (-3).toCbor() to ByteArray(it).toCbor() },
            ),
        )
        val ec2 = listOf(key(2, 1, 32, 32), key(2, 2, 48, 48))
        val okp = listOf(key(1, 4, 32, null), key(1, 5, 56, null), key(1, 6, 32, null))
        for (map in ec2 + okp) {
            val key = CoseKey.fromCbor(map)
            assertEquals(key.curve!!.keyType.publicKeyLength, key.rawPublicKey().size)
        }
        val invalid = mapOf(
            key(2, 4, 32, 32) to "EC2 COSE_Key with curve X25519",
            key(2, 6, 32, 32) to "EC2 COSE_Key with curve ED25519",
            key(1, 1, 32, null) to "OKP COSE_Key with curve P_256",
            key(1, 2, 48, null) to "OKP COSE_Key with curve P_384",
            key(2, 1, 31, 33) to "COSE_Key x has 31 bytes, P_256 needs 32",
            key(2, 1, 33, 31) to "COSE_Key x has 33 bytes, P_256 needs 32",
            key(2, 1, 32, 31) to "COSE_Key y has 31 bytes, P_256 needs 32",
            key(2, 2, 32, 32) to "COSE_Key x has 32 bytes, P_384 needs 48",
            key(1, 6, 7, null) to "COSE_Key x has 7 bytes, ED25519 needs 32",
            key(1, 5, 32, null) to "COSE_Key x has 32 bytes, X448 needs 56",
            key(1, 4, 0, null) to "COSE_Key x has 0 bytes, X25519 needs 32",
        )
        for ((map, diagnostic) in invalid) {
            assertEquals(diagnostic, assertFailsWith<CborException>(diagnostic) { CoseKey.fromCbor(map) }.message)
        }
    }

    /** RFC 9052 §7.1: alg restricts a key to one algorithm; misread or dropped, it would restrict nothing. */
    @Test
    fun algIsNeverTruncatedOrDropped() {
        val crv = (-1).toCbor() to 6.toCbor()
        val x = (-2).toCbor() to ByteArray(32).toCbor()
        fun okp(alg: CborValue) = CborMap(1.toCbor() to 1.toCbor(), 3.toCbor() to alg, crv, x)
        fun akp(alg: CborValue, pub: Int) =
            CborMap(1.toCbor() to 7.toCbor(), 3.toCbor() to alg, (-1).toCbor() to ByteArray(pub).toCbor())
        assertEquals(-8, CoseKey.fromCbor(okp((-8).toCbor())).algorithm)
        assertEquals(Int.MIN_VALUE, CoseKey.fromCbor(okp(Int.MIN_VALUE.toCbor())).algorithm)
        // 2^32 - 48 has the low 32 bits of -48, ML-DSA-44.
        val truncated = ((1L shl 32) - 48).toCbor()
        val text = "ML-DSA-44".toCbor()
        for (map in listOf(okp(truncated), akp(truncated, 1312), okp("EdDSA".toCbor()), akp(text, 1312))) {
            assertFailsWith<CborException>(map.toString().take(40)) { CoseKey.fromCbor(map) }
        }
        // RFC 9964 §7.3: alg fixes the length of pub.
        for ((alg, length) in listOf(-48 to 1312, -49 to 1952, -50 to 2592)) {
            assertEquals(length, CoseKey.fromCbor(akp(alg.toCbor(), length)).x.size)
            val failure = assertFailsWith<CborException> { CoseKey.fromCbor(akp(alg.toCbor(), length - 1)) }
            assertEquals("AKP COSE_Key pub has ${length - 1} bytes, alg $alg needs $length", failure.message)
        }
        // An algorithm kcoap does not know has no length to check.
        assertEquals(-999, CoseKey.fromCbor(akp((-999).toCbor(), 5)).algorithm)
    }

    /**
     * RFC 9964 §3 forbids the private part in a public key, and nothing public has a use for it. Where it is, the key was
     * exported by mistake, and a credential made of it would send it to every peer.
     */
    @Test
    fun aKeyWithItsPrivatePartIsRefused() {
        fun key(kty: Int, vararg others: Pair<Int, CborValue>) =
            CborMap(listOf(1 to kty.toCbor(), *others).map { (label, value) -> label.toCbor() to value })
        val secret = ByteArray(32) { 0x55 }.toCbor()
        val x = ByteArray(32) { 1 }.toCbor()
        val pub = ByteArray(KeyType.ML_DSA_44.publicKeyLength).toCbor()
        val keys = mapOf(
            "EC2" to Pair(key(2, -1 to 1.toCbor(), -2 to x, -3 to x), -4),
            "OKP" to Pair(key(1, -1 to 6.toCbor(), -2 to x), -4),
            "AKP" to Pair(key(7, 3 to (-48).toCbor(), -1 to pub), -2),
        )
        for ((name, given) in keys) {
            val (public, label) = given
            CoseKey.fromCbor(public)
            val whole = CborMap(public.entries + (label.toCbor() to secret))
            val failure = assertFailsWith<CborException>(name) { CoseKey.fromCbor(whole) }
            assertTrue("private" in failure.message.orEmpty(), failure.message)
            assertTrue("55" !in failure.message.orEmpty(), failure.message)
            val claims = CborMap(8.toCbor() to CborMap(1.toCbor() to whole))
            assertFailsWith<CborException>(name) { CwtClaimsSet.decode(claims.encode()) }
        }
    }

    /** RFC 9052 §9: no map with the same label twice is processed, whichever label and however the map was parsed. */
    @Test
    fun rfc9052Section9RepeatedLabelsAreRefused() {
        val key = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, ByteArray(32) { 7 })
        for (extra in listOf((-2).toCbor() to ByteArray(32).toCbor(), 1.toCbor() to 1.toCbor())) {
            val failure = assertFailsWith<CborException> { CoseKey.fromCbor(CborMap(key.toCbor().entries + extra)) }
            assertEquals("COSE_Key with the same label twice", failure.message)
        }
        val unknown = (-70_000).toCbor() to 0.toCbor()
        assertEquals(key, CoseKey.fromCbor(CborMap(key.toCbor().entries + unknown)), "unknown parameters are ignored")
        assertFailsWith<CborException> { CoseKey.fromCbor(CborMap(key.toCbor().entries + unknown + unknown)) }

        // The same key as the confirmation key of a CCS, and a CCS with two cnf claims or two subjects.
        val x = "2158200707070707070707070707070707070707070707070707070707070707070707"
        assertEquals(key, CwtClaimsSet.decode("a108a101a301012006$x".hexToBytes()).confirmationKey)
        for (ccs in listOf(
            "a108a101a4010120062158200808080808080808080808080808080808080808080808080808080808080808$x",
            "a208a101a301012006${x}08a101a301012006$x",
            "a30261610261" + "6208a101a301012006$x",
            "a108a201a301012006${x}01a301012006$x",
        )) {
            assertFailsWith<CborException>(ccs) { CwtClaimsSet.decode(ccs.hexToBytes()) }
        }
    }

    /**
     * RFC 9052 §7.1 alg. RFC 9864 §4.2.1 gives ES256 with P-256, ES384 with P-384 and EdDSA with Ed25519 identifiers of
     * their own, -9, -51 and -19.
     */
    @Test
    fun rfc9864TheAlgorithmOfAKeyMayBeGivenUnderEitherName() {
        fun key(algorithm: Int?) =
            CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, ByteArray(32), algorithm = algorithm)
        val names = mapOf(
            SignatureAlgorithm.ES256 to setOf(-7, -9),
            SignatureAlgorithm.ES384 to setOf(-35, -51),
            SignatureAlgorithm.EDDSA to setOf(-8, -19),
            SignatureAlgorithm.ML_DSA_44 to setOf(-48),
            SignatureAlgorithm.ML_DSA_65 to setOf(-49),
            SignatureAlgorithm.ML_DSA_87 to setOf(-50),
        )
        assertEquals(SignatureAlgorithm.entries.toSet(), names.keys)
        for ((algorithm, ids) in names) {
            assertTrue(key(null).permitsAlgorithm(algorithm))
            for (id in names.values.flatten() + listOf(-36, -52, -53, 0, 10)) {
                assertEquals(id in ids, key(id).permitsAlgorithm(algorithm), "$algorithm and $id")
            }
        }
    }

    /** RFC 9052 §7.1 key_ops, which RFC 9053 §2.1, §2.2 and §6.3.1 have a user of the key check. */
    @Test
    fun keyOperationsSayWhatAKeyIsFor() {
        fun key(ops: CborValue?) = CoseKey.fromCbor(
            CborMap(
                listOfNotNull(
                    1.toCbor() to 1.toCbor(),
                    ops?.let { 4.toCbor() to it },
                    (-1).toCbor() to 6.toCbor(),
                    (-2).toCbor() to ByteArray(32).toCbor(),
                ),
            ),
        )
        fun ops(vararg values: Int) = CborArray(values.map { it.toCbor() })
        val cases = listOf(
            Triple(null, true, true),
            Triple(ops(), false, true),
            Triple(ops(2), true, false),
            Triple(ops(1, 2), true, false),
            Triple(ops(7), false, true),
            Triple(ops(8), false, true),
            Triple(ops(2, 7, 2), true, true),
            Triple(ops(1), false, false),
        )
        for ((ops, verification, agreement) in cases) {
            val key = key(ops)
            assertEquals(verification to agreement, key.permitsVerification to key.permitsKeyAgreement, "$ops")
            assertEquals(ops?.items?.map { it.asInt() }?.toSet(), key.keyOperations)
            assertEquals(key, CoseKey.fromCbor(key.toCbor()), "key_ops survive encoding")
        }
        assertEquals(listOf(1L, 4L, -1L, -2L), key(ops(2)).toCbor().entries.map { (it.first as CborInt).value })
        assertNotEquals(key(null), key(ops(2)))
        val text = "verify".toCbor()
        for (malformed in listOf(2.toCbor(), text, CborArray(text), CborArray((1L shl 40).toCbor()))) {
            assertFailsWith<CborException>("$malformed") { key(malformed) }
        }
    }

    /**
     * RFC 8392 §3.1: the registered claims are there to read, and not enforced: `exp` 1 is January 1970. A claim of
     * the wrong type makes the claims set malformed rather than going missing.
     */
    @Test
    fun rfc8392Section3_1ClaimsAreExposed() {
        val cnf = "08a101a301012006" + "2158200707070707070707070707070707070707070707070707070707070707070707"
        val claims = "0163697373" + "0263737562" + "0363617564" + "0401" + "051a514b67b0" + "0620"
        val encoded = ("a7" + claims + cnf).hexToBytes()
        val all = CwtClaimsSet.decode(encoded)
        assertContentEquals(encoded, all.encoded)
        assertEquals("iss", all.issuer)
        assertEquals("sub", all.subject)
        assertEquals(listOf("aud"), all.audience)
        assertEquals(Instant.parse("1970-01-01T00:00:01Z"), all.expirationTime)
        assertEquals(Instant.parse("2013-03-21T20:04:00Z"), all.notBefore)
        assertEquals(Instant.parse("1969-12-31T23:59:59Z"), all.issuedAt)

        val several = CwtClaimsSet.decode(("a2" + "0382616161" + "62" + cnf).hexToBytes())
        assertEquals(listOf("a", "b"), several.audience)
        assertNull(several.subject)

        val none = CwtClaimsSet.decode(("a1$cnf").hexToBytes())
        for (set in listOf(none, CwtClaimsSet(null, none.confirmationKey))) {
            assertEquals(emptyList(), set.audience)
            assertNull(set.issuer)
            assertEquals(listOf(null, null, null), listOf(set.expirationTime, set.notBefore, set.issuedAt))
        }

        // Times as far away as an integer goes are still before and after now.
        val extremes = CwtClaimsSet.decode(("a3" + "041b7fffffffffffffff" + "053b7fffffffffffffff" + cnf).hexToBytes())
        assertTrue(extremes.notBefore!! < Instant.fromEpochSeconds(0) && Instant.fromEpochSeconds(0) < extremes.expirationTime!!)

        val malformed = listOf(
            "0101", // iss as an integer
            "0304", // aud as an integer
            "038101", // aud as an array of integers
            "0380", // aud for nobody, which must not look like no aud at all
            "046131", // exp as text
            "04c101", // exp with tag 1, which RFC 8392 §2 has left out
            "05f5", // nbf as a boolean
            "064101", // iat as a byte string
        )
        for (claim in malformed) {
            assertFailsWith<CborException>(claim) { CwtClaimsSet.decode(("a2$claim$cnf").hexToBytes()) }
        }
        val fraction = assertFailsWith<CborException> { CwtClaimsSet.decode(("a204f93e00$cnf").hexToBytes()) }
        assertEquals("Floating-point values are not supported (at byte 2)", fraction.message)
    }

    /** RFC 9528 §9.8 wants one encoding of everything, RFC 9052 §9 forbids repeated labels, RFC 8747 §3.1 two keys. */
    @Test
    fun claimsSetsAreReadStrictly() {
        val key = "a301012006" + "2158200707070707070707070707070707070707070707070707070707070707070707"
        CwtClaimsSet.decode("a108a101$key".hexToBytes())
        val twoKeys = assertFailsWith<CborException> { CwtClaimsSet.decode("a108a201${key}0240".hexToBytes()) }
        assertEquals("cnf claim with more than one key", twoKeys.message)
        for (longer in listOf("b80108a101$key", "a11808a101$key", "a108a1190001$key")) {
            val failure = assertFailsWith<CborException>(longer) { CwtClaimsSet.decode(longer.hexToBytes()) }
            assertTrue(failure.message!!.startsWith("Not the shortest encoding"), failure.message)
        }
        // Keys in another order than RFC 8949 §4.2.1 are fine: RFC 9529's own credentials have kid after kty.
        assertEquals("x", CwtClaimsSet.decode("a208a101${key}026178".hexToBytes()).subject)
        // A credential has a handful of items; one of thousands is refused before it is built.
        val array = CborMap(99.toCbor() to CborArray(List(2000) { 0.toCbor() })).encode()
        assertTrue("More than" in assertFailsWith<CborException> { CwtClaimsSet.decode(array) }.message!!)
        for (notAMap in listOf("01", "a108a1", "a10801", "a108a10101")) {
            assertFailsWith<CborException>(notAMap) { CwtClaimsSet.decode(notAMap.hexToBytes()) }
        }
    }

    /** RFC 9529 §3: CRED_R of trace 2, a CCS for the subject "example.edu" with a P-256 key. */
    @Test
    fun cwtClaimsSetKeepsReceivedBytes() {
        val credR = (
            "a2026b6578616d706c652e65647508a101a501020241322001215820bbc34960526ea4d32e940cad2a23414" +
                "8ddc21791a12afbcbac93622046dd44f02258204519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072"
            ).hexToBytes()
        val ccs = CwtClaimsSet.decode(credR)
        assertEquals("example.edu", ccs.subject)
        assertContentEquals(byteArrayOf(0x32), ccs.confirmationKey!!.kid)
        assertEquals(CoseCurve.P_256, ccs.confirmationKey?.curve)
        assertContentEquals(credR, ccs.encoded)
        assertContentEquals(credR, CwtClaimsSet(ccs.subject, ccs.confirmationKey).encoded)
        assertEquals("CwtClaimsSet(subject=example.edu, CoseKey(EC2, P_256, kid=32))", ccs.toString())
        for (withoutKey in listOf("a0", "a108a0")) {
            assertNull(CwtClaimsSet.decode(withoutKey.hexToBytes()).confirmationKey, "only EDHOC needs one")
        }
    }
}
