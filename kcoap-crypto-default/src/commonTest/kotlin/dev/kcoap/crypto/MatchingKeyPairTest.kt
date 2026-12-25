package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The default backend imports a key pair only when its halves belong together, on every target. */
class MatchingKeyPairTest {
    private val backend = DefaultCryptoBackend()
    private val types = listOf(KeyType.X25519, KeyType.ED25519, KeyType.P256, KeyType.P384)

    private val PrivateKey.raw: ByteArray get() = (this as SoftwarePrivateKey).encoded()

    @Test
    fun aGeneratedPairIsImportedAgain() = runTest {
        for (type in types) {
            val pair = backend.generateKeyPair(type)
            val imported = backend.importKeyPair(type, pair.privateKey.raw, pair.publicKey)
            assertContentEquals(pair.privateKey.raw, imported.privateKey.raw, type.name)
            assertContentEquals(pair.publicKey, imported.publicKey, type.name)
            assertEquals(type, imported.type)
        }
    }

    @Test
    fun thePublicKeyOfAnotherPairIsRefused() = runTest {
        for (type in types) {
            val pair = backend.generateKeyPair(type)
            val other = backend.generateKeyPair(type)
            assertFailsWith<IllegalArgumentException>(type.name) {
                backend.importKeyPair(type, pair.privateKey.raw, other.publicKey)
            }
        }
    }

    /** Both halves of an X25519 or Ed25519 key are 32 bytes long, so a script can swap them unnoticed. */
    @Test
    fun swappedHalvesAreRefused() = runTest {
        for (type in listOf(KeyType.X25519, KeyType.ED25519)) {
            val pair = backend.generateKeyPair(type)
            assertFailsWith<IllegalArgumentException>(type.name) {
                backend.importKeyPair(type, pair.publicKey, pair.privateKey.raw)
            }
        }
    }

    /** `(x, p - y)` agrees on the same x-coordinates as `(x, y)`, so an agreement alone would not notice it. */
    @Test
    fun theNegativeOfThePublicPointIsRefused() = runTest {
        for (type in listOf(KeyType.P256, KeyType.P384)) {
            val pair = backend.generateKeyPair(type)
            val coordinate = (type.publicKeyLength - 1) / 2
            val isOdd = pair.publicKey.last().toInt() and 1 == 1
            val negative = Sec1.decompress(type, byteArrayOf(if (isOdd) 2 else 3) + pair.publicKey.copyOfRange(1, 1 + coordinate))
            assertFailsWith<IllegalArgumentException>(type.name) { backend.importKeyPair(type, pair.privateKey.raw, negative) }
        }
    }

    @Test
    fun aPublicKeyOfLowOrderBelongsToNoPrivateKey() = runTest {
        val pair = backend.generateKeyPair(KeyType.X25519)
        assertFailsWith<IllegalArgumentException> { backend.importKeyPair(KeyType.X25519, pair.privateKey.raw, ByteArray(32)) }
    }

    /** A decorator that adds ML-KEM may import through this backend, which can check no more than the lengths. */
    @Test
    fun aPostQuantumPairIsKeptAsItIs() = runTest {
        val pair = backend.importKeyPair(KeyType.ML_KEM_512, ByteArray(64) { 1 }, ByteArray(800))
        assertContentEquals(ByteArray(64) { 1 }, pair.privateKey.raw)
        assertFailsWith<IllegalArgumentException> { backend.importKeyPair(KeyType.ML_KEM_512, ByteArray(65), ByteArray(800)) }
    }
}
