package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.backend.pkcs8Of
import dev.kcoap.crypto.backend.softwarePairOf
import dev.kcoap.crypto.backend.withRawKey
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDH
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The copies of a private key that the default backend hands to the platform, or takes from it, are wiped
 * once the platform is done with them; the key itself keeps its material.
 */
class RawPrivateKeysTest {
    private val material = ByteArray(32) { (it + 1).toByte() }

    @Test
    fun theCopyHandedToThePlatformIsWipedAfterUse() {
        val key = SoftwarePrivateKey(KeyType.X25519, material)
        var handed: ByteArray? = null
        val result = key.withRawKey { raw ->
            assertContentEquals(material, raw)
            handed = raw
            "done"
        }
        assertEquals("done", result)
        assertTrue(assertNotNull(handed).all { it == 0.toByte() })
        assertContentEquals(material, key.encoded())
    }

    @Test
    fun theCopyIsWipedWhenThePlatformFails() {
        val key = SoftwarePrivateKey(KeyType.P256, material)
        var handed: ByteArray? = null
        assertFailsWith<IllegalArgumentException> {
            key.withRawKey { raw ->
                handed = raw
                throw IllegalArgumentException("rejected by the platform")
            }
        }
        assertTrue(assertNotNull(handed).all { it == 0.toByte() })
        assertContentEquals(material, key.encoded())
    }

    @Test
    fun aHandleOfAnotherBackendHasNoRawKey() {
        val foreign = object : PrivateKey(KeyType.X25519) {}
        var ran = false
        assertFailsWith<IllegalArgumentException> { foreign.withRawKey { ran = true } }
        assertEquals(false, ran)
    }

    @Test
    fun aDestroyedKeyHandsOutNoCopy() {
        val key = SoftwarePrivateKey(KeyType.ED25519, material)
        key.destroy()
        var handed: ByteArray? = null
        assertFailsWith<IllegalStateException> { key.withRawKey { handed = it } }
        assertNull(handed)
    }

    @Test
    fun theEncodingOfAGeneratedKeyIsWipedOnceTheKeyHoldsItsOwnCopy() {
        val encoding = material.copyOf()
        val pair = softwarePairOf(KeyType.ED25519, ByteArray(32) { 5 }, encoding)
        assertTrue(encoding.all { it == 0.toByte() })
        assertEquals(KeyType.ED25519, pair.type)
        assertContentEquals(ByteArray(32) { 5 }, pair.publicKey)
        assertContentEquals(material, (pair.privateKey as SoftwarePrivateKey).encoded())
    }

    /** What a platform gets that takes no P-256 or P-384 key without it. */
    @Test
    fun aKeyFromTheBackendKnowsItsPublicHalf() = runTest {
        val backend = DefaultCryptoBackend()
        for (type in listOf(KeyType.X25519, KeyType.ED25519, KeyType.P256, KeyType.P384)) {
            val made = backend.generateKeyPair(type)
            val key = made.privateKey as SoftwarePrivateKey
            assertContentEquals(made.publicKey, key.publicKey, "$type, generated")
            val imported = backend.importKeyPair(type, key.encoded(), made.publicKey).privateKey as SoftwarePrivateKey
            assertContentEquals(made.publicKey, imported.publicKey, "$type, imported")
        }
        assertNull(SoftwarePrivateKey(KeyType.P256, material).publicKey)
    }

    /** Every platform reads the encoding, though only some need it, and finds the same key in it. */
    @Test
    fun thePkcs8EncodingIsTheKey() = runTest {
        for ((type, curve) in listOf(KeyType.P256 to EC.Curve.P256, KeyType.P384 to EC.Curve.P384)) {
            val made = DefaultCryptoBackend().generateKeyPair(type)
            val raw = (made.privateKey as SoftwarePrivateKey).encoded()
            val encoded = pkcs8Of(type, raw, made.publicKey)
            val key = CryptographyProvider.Default.get(ECDH).privateKeyDecoder(curve)
                .decodeFromByteArray(EC.PrivateKey.Format.DER, encoded)
            assertContentEquals(raw, key.encodeToByteArray(EC.PrivateKey.Format.RAW), type.name)
        }
        assertFailsWith<IllegalArgumentException> { pkcs8Of(KeyType.X25519, material, material) }
    }

    /** Wiping the copies leaves the key usable: it signs and agrees again and again, with the same results. */
    @Test
    fun keysStayUsableAfterTheBackendWipesItsCopies() = runTest {
        val backend = DefaultCryptoBackend()
        for (type in listOf(KeyType.X25519, KeyType.P256, KeyType.P384)) {
            val own = backend.generateKeyPair(type)
            val peer = backend.generateKeyPair(type)
            val first = backend.keyAgreement(own.privateKey, peer.publicKey)
            assertContentEquals(first, backend.keyAgreement(own.privateKey, peer.publicKey), type.name)
            assertContentEquals(first, backend.keyAgreement(peer.privateKey, own.publicKey), type.name)
        }
        for (algorithm in listOf(SignatureAlgorithm.EDDSA, SignatureAlgorithm.ES256, SignatureAlgorithm.ES384)) {
            val key = backend.generateKeyPair(algorithm.keyType)
            val data = "signed twice".encodeToByteArray()
            repeat(2) {
                val signature = backend.sign(algorithm, key.privateKey, data)
                assertTrue(backend.verify(algorithm, key.publicKey, data, signature), algorithm.name)
            }
        }
    }
}
