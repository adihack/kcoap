package dev.kcoap.crypto.keystore

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.CryptoBackendConformanceTest
import dev.kcoap.crypto.testsuite.HostileInputConformanceTest
import kotlinx.coroutines.test.TestResult
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A store of a test's own, which computes with [software], and counts what it is asked. */
private class ToyStoredKey(private val software: CryptoBackend, private val inner: PrivateKey) :
    StoredPrivateKey(inner.type) {
    var calls = 0
        private set

    override suspend fun sign(algorithm: SignatureAlgorithm, data: ByteArray): ByteArray {
        calls++
        return software.sign(algorithm, inner, data)
    }

    override suspend fun keyAgreement(peerPublicKey: ByteArray): ByteArray {
        calls++
        return software.keyAgreement(inner, peerPublicKey)
    }
}

/** The contract with a store that an application wrote, on every platform. */
class ToyStoredKeyTest : StoredKeyContractTest() {
    override suspend fun signingKey(algorithm: SignatureAlgorithm): KeyPair? =
        if (software.supports(algorithm)) stored(algorithm.keyType) else null

    override suspend fun agreementKey(curve: EcdhCurve): KeyPair? =
        if (software.supports(curve.keyType)) stored(curve.keyType) else null

    private suspend fun stored(type: KeyType): KeyPair =
        software.generateKeyPair(type).let { KeyPair(it.publicKey, ToyStoredKey(software, it.privateKey)) }
}

/** Keys in memory and everything without a key work as if the decorator were not there. */
class KeyStoreConformanceTest : CryptoBackendConformanceTest() {
    override fun createBackend(): CryptoBackend = KeyStoreCryptoBackend(DefaultCryptoBackend())
}

class KeyStoreHostileInputTest : HostileInputConformanceTest() {
    override fun createBackend(): CryptoBackend = KeyStoreCryptoBackend(DefaultCryptoBackend())
}

class KeyStoreCryptoBackendTest {
    private val software = DefaultCryptoBackend()
    private val crypto = KeyStoreCryptoBackend(software)

    /** A store that answers [answer] to everything. */
    private class Answering(type: KeyType, private val answer: ByteArray) : StoredPrivateKey(type) {
        override suspend fun sign(algorithm: SignatureAlgorithm, data: ByteArray): ByteArray = answer

        override suspend fun keyAgreement(peerPublicKey: ByteArray): ByteArray = answer
    }

    /** A store that can nothing. */
    private class Idle(type: KeyType) : StoredPrivateKey(type)

    @Test
    fun aKeyIsUsedForItsOwnAlgorithmOnly(): TestResult = runTest {
        val key = ToyStoredKey(software, software.generateKeyPair(KeyType.P256).privateKey)
        assertFailsWith<IllegalArgumentException> { crypto.sign(SignatureAlgorithm.ES384, key, byteArrayOf(1)) }
        val failure = assertFailsWith<IllegalArgumentException> {
            crypto.keyAgreement(Idle(KeyType.ED25519), ByteArray(32) { 9 })
        }
        assertEquals("ED25519 keys agree on no secret", failure.message)
        assertEquals(0, key.calls)
    }

    @Test
    fun anAnswerThatCannotBeOneIsAFailureOfTheStore(): TestResult = runTest {
        val peer = software.generateKeyPair(KeyType.P256).publicKey
        val short = Answering(KeyType.P256, ByteArray(31) { 1 })
        val signing = assertFailsWith<StoredKeyException> {
            crypto.sign(SignatureAlgorithm.ES256, short, byteArrayOf(1))
        }
        assertEquals("A signature of ES256 has 64 bytes; Answering(P256) returned 31", signing.message)
        val agreeing = assertFailsWith<StoredKeyException> { crypto.keyAgreement(short, peer) }
        assertEquals("A secret of P_256 has 32 bytes; Answering(P256) returned 31", agreeing.message)
    }

    /** RFC 7748 §6.1: a store may compute with a key of low order, and give the zeros out. */
    @Test
    fun aSecretOfZerosIsRefused(): TestResult = runTest {
        val careless = Answering(KeyType.X25519, ByteArray(32))
        assertFailsWith<IllegalArgumentException> { crypto.keyAgreement(careless, ByteArray(32)) }
    }

    @Test
    fun aCompressedPointReachesTheStoreUncompressed(): TestResult = runTest {
        val ours = software.generateKeyPair(KeyType.P256)
        val peer = software.generateKeyPair(KeyType.P256)
        val sign = (2 + (peer.publicKey.last().toInt() and 1)).toByte()
        val compressed = byteArrayOf(sign) + peer.publicKey.copyOfRange(1, 33)
        assertContentEquals(
            software.keyAgreement(ours.privateKey, peer.publicKey),
            crypto.keyAgreement(ToyStoredKey(software, ours.privateKey), compressed),
        )
    }

    @Test
    fun aStoreDoesNothingThatItsClassDoesNotSay(): TestResult = runTest {
        val key = Idle(KeyType.P256)
        val peer = software.generateKeyPair(KeyType.P256).publicKey
        val signing = assertFailsWith<StoredKeyException> { crypto.sign(SignatureAlgorithm.ES256, key, byteArrayOf(1)) }
        assertEquals("The store does not sign with Idle(P256)", signing.message)
        assertNull(signing.cause)
        assertFailsWith<StoredKeyException> { crypto.keyAgreement(key, peer) }
    }

    /** One backend for the key in the store and the ones in memory. */
    @Test
    fun keysInMemoryStayWithTheSoftware(): TestResult = runTest {
        val keys = crypto.generateKeyPair(KeyType.P256)
        val signature = crypto.sign(SignatureAlgorithm.ES256, keys.privateKey, byteArrayOf(1))
        assertTrue(crypto.verify(SignatureAlgorithm.ES256, keys.publicKey, byteArrayOf(1), signature))
        val peer = crypto.generateKeyPair(KeyType.P256)
        assertContentEquals(
            crypto.keyAgreement(keys.privateKey, peer.publicKey),
            crypto.keyAgreement(peer.privateKey, keys.publicKey),
        )
    }
}
