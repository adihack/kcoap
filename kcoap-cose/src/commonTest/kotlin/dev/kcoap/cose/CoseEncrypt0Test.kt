package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborNull
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.KcoapException
import dev.kcoap.common.toHex
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class CoseEncrypt0Test {
    private val crypto = DefaultCryptoBackend()
    private val plaintext = "plaintext".encodeToByteArray()

    private fun keyFor(algorithm: AeadAlgorithm) = ByteArray(algorithm.keyLength) { it.toByte() }

    private fun ivHeaders(iv: ByteArray) = CoseHeaders(unprotected = CborMap(CoseHeader.IV.toCbor() to iv.toCbor()))

    private fun partialIvHeaders(partialIv: ByteArray) =
        CoseHeaders(unprotected = CborMap(CoseHeader.PARTIAL_IV.toCbor() to partialIv.toCbor()))

    @Test
    fun everyAlgorithmOfTheBackendEncrypts() = runTest {
        val algorithms = AeadAlgorithm.entries.filter { crypto.supports(it) }
        assertEquals(true, AeadAlgorithm.AES_CCM_16_64_128 in algorithms && AeadAlgorithm.A256GCM in algorithms)
        for (algorithm in algorithms) {
            val key = keyFor(algorithm)
            val headers = ivHeaders(ByteArray(algorithm.nonceLength) { 7 })
            val message = CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, headers)
            for (isTagged in listOf(true, false)) {
                val received = CoseEncrypt0.decode(message.encode(isTagged))
                assertContentEquals(plaintext, received.decrypt(key, algorithm, crypto), "$algorithm")
            }
            assertRefused(Reason.AUTHENTICATION) { message.decrypt(ByteArray(key.size), algorithm, crypto) }
        }
    }

    /** It joins the parameters that the caller gives, in either bucket. */
    @Test
    fun aRandomIvIsAnotherOneEachTime() = runTest {
        val kid = byteArrayOf(1, 7)
        val headers = CoseHeaders(
            CborMap(CoseHeader.CONTENT_TYPE.toCbor() to 60.toCbor()), CborMap(CoseHeader.KID.toCbor() to kid.toCbor()),
        )
        for (algorithm in listOf(AeadAlgorithm.A128GCM, AeadAlgorithm.AES_CCM_16_64_128)) {
            val key = keyFor(algorithm)
            val messages = List(3) {
                CoseEncrypt0.decode(CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, headers).encode())
            }
            for (message in messages) {
                assertContentEquals(kid, message.headers.keyId)
                assertEquals(60.toCbor(), message.headers.protected[CoseHeader.CONTENT_TYPE])
            }
            val ivs = messages.map { it.headers.bytes(CoseHeader.IV)!!.toHex() }
            assertEquals(3, ivs.toSet().size)
            assertEquals(algorithm.nonceLength * 2, ivs.first().length)
            for (message in messages) assertContentEquals(plaintext, message.decrypt(key, algorithm, crypto))
        }
    }

    /** Random nonces of 7 bytes repeat after some 2^28 messages, which gives the plaintexts away: the caller counts. */
    @Test
    fun aShortNonceIsNeverChosenAtRandom() = runTest {
        for (algorithm in AeadAlgorithm.entries.filter { it.nonceLength == 7 }) {
            val key = keyFor(algorithm)
            assertFailsWith<IllegalArgumentException>("$algorithm") {
                CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto)
            }
        }
    }

    /** RFC 9052 §3.1: the Partial IV is padded on the left and combined with the context IV by XOR. */
    @Test
    fun rfc9052Section3_1APartialIvNeedsTheContextIv() = runTest {
        val algorithm = AeadAlgorithm.AES_CCM_64_64_128
        val key = keyFor(algorithm)
        val contextIv = ByteArray(7) { 0x11 }
        val headers = partialIvHeaders(byteArrayOf(2, 1))
        val message = CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, headers, contextIv = contextIv)
        assertContentEquals(plaintext, message.decrypt(key, algorithm, crypto, contextIv = contextIv))
        val whole = ivHeaders(byteArrayOf(0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x10))
        val same = CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, whole)
        assertEquals(ciphertextOf(same).toHex(), ciphertextOf(message).toHex(), "the nonce is 11 11 11 11 11 13 10")

        assertRefused(Reason.CONTENT) { message.decrypt(key, algorithm, crypto) }
        assertRefused(Reason.AUTHENTICATION) { message.decrypt(key, algorithm, crypto, contextIv = ByteArray(7)) }
        assertFailsWith<IllegalArgumentException> { message.decrypt(key, algorithm, crypto, contextIv = ByteArray(8)) }
        assertFailsWith<IllegalArgumentException> {
            val tooLong = partialIvHeaders(ByteArray(8))
            CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, tooLong, contextIv = contextIv)
        }
        assertFailsWith<IllegalArgumentException> {
            CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, partialIvHeaders(byteArrayOf(1)))
        }
    }

    /** What a peer sends is refused as such, whatever its lengths are; the caller's own mistakes are the caller's. */
    @Test
    fun wrongLengths() = runTest {
        val algorithm = AeadAlgorithm.A128GCM
        val key = keyFor(algorithm)
        val headers = CborMap(CoseHeader.ALG.toCbor() to algorithm.coseId.toCbor()).encode().toCbor()
        fun received(iv: Int?, ciphertext: Int) = CoseEncrypt0.decode(
            CborArray(
                headers, CborMap(listOfNotNull(iv?.let { CoseHeader.IV.toCbor() to ByteArray(it).toCbor() })),
                ByteArray(ciphertext).toCbor(),
            ).encode(),
        )
        for (iv in listOf(null, 0, 11, 13)) {
            assertRefused(Reason.CONTENT) { received(iv, 32).decrypt(key, algorithm, crypto) }
        }
        for (size in listOf(0, 15)) assertRefused(Reason.CONTENT) { received(12, size).decrypt(key, algorithm, crypto) }
        assertRefused(Reason.AUTHENTICATION) { received(12, 16).decrypt(key, algorithm, crypto) }
        val detached = CoseEncrypt0.decode(CborArray(headers, CborMap(), CborNull).encode())
        assertRefused(Reason.CONTENT) { detached.decrypt(key, algorithm, crypto) }

        assertFailsWith<IllegalArgumentException> { received(12, 32).decrypt(ByteArray(15), algorithm, crypto) }
        assertFailsWith<IllegalArgumentException> { CoseEncrypt0.encrypt(plaintext, ByteArray(32), algorithm, crypto) }
        assertFailsWith<IllegalArgumentException> {
            CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, ivHeaders(ByteArray(13)))
        }
        val ccm = AeadAlgorithm.AES_CCM_16_64_128
        assertFailsWith<IllegalArgumentException> { CoseEncrypt0.encrypt(ByteArray(65_536), keyFor(ccm), ccm, crypto) }
        val empty = CoseEncrypt0.encrypt(ByteArray(0), key, algorithm, crypto)
        assertEquals(0, empty.decrypt(key, algorithm, crypto).size)
    }

    @Test
    fun everyChangedByteIsNoticed() = runTest {
        val algorithm = AeadAlgorithm.A128GCM
        val key = keyFor(algorithm)
        val external = byteArrayOf(1, 2)
        val bytes = CoseEncrypt0.encrypt(plaintext, key, algorithm, crypto, externalAad = external).encode()
        assertContentEquals(plaintext, CoseEncrypt0.decode(bytes).decrypt(key, algorithm, crypto, external))
        for (index in bytes.indices) {
            val changed = bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertFailsWith<KcoapException>("byte $index") {
                CoseEncrypt0.decode(changed).decrypt(key, algorithm, crypto, external)
            }
        }
        assertRefused(Reason.AUTHENTICATION) { CoseEncrypt0.decode(bytes).decrypt(key, algorithm, crypto) }
        assertRefused(Reason.ALGORITHM) {
            CoseEncrypt0.decode(bytes).decrypt(key, AeadAlgorithm.AES_CCM_16_64_128, crypto, external)
        }
    }

    /** The key is the caller's, who may use it again or wipe it. The backend gets a copy, of which nothing stays. */
    @Test
    fun theKeyStaysTheCallers() = runTest {
        val algorithm = AeadAlgorithm.A128GCM
        val key = keyFor(algorithm)
        val given = mutableListOf<ByteArray>()
        val recording = object : CryptoBackend by crypto {
            override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
                given += key
                return crypto.aead(algorithm, key)
            }
        }
        val message = CoseEncrypt0.encrypt(plaintext, key, algorithm, recording)
        assertContentEquals(plaintext, message.decrypt(key, algorithm, recording))
        assertRefused(Reason.AUTHENTICATION) { message.decrypt(key, algorithm, recording, byteArrayOf(1)) }
        assertContentEquals(keyFor(algorithm), key)
        assertEquals(List(3) { "00".repeat(key.size) }, given.map { it.toHex() })
        assertNotEquals(plaintext.toHex(), ciphertextOf(message).copyOf(plaintext.size).toHex())
    }

    private fun ciphertextOf(message: CoseEncrypt0): ByteArray =
        ((Cbor.decode(message.encode(isTagged = false)) as CborArray).items[2] as CborBytes).bytes

    private suspend fun assertRefused(reason: Reason, block: suspend () -> Unit) {
        val failure = assertFailsWith<CoseException> { block() }
        assertEquals(reason, failure.reason, failure.message)
    }
}
