package dev.kcoap.oscore

import dev.kcoap.common.toHex
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.test.assertEquals

/**
 * [delegate] that writes down the key and the nonce of every encryption, whoever makes it. RFC 8613 §7.2 and
 * §D.4 rest on one rule: no nonce is used twice with one key. Here it is checked where it counts, at the
 * cipher, so a test need not know which part of the library is to keep it.
 */
internal class NonceRecorder(private val delegate: CryptoBackend) : CryptoBackend by delegate {
    private val lock = Mutex()
    private val used = HashMap<String, Int>()

    override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
        val name = key.toHex()
        val aead = delegate.aead(algorithm, key)
        return object : Aead by aead {
            override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
                val use = "$name ${nonce.toHex()}"
                lock.withLock { used[use] = (used[use] ?: 0) + 1 }
                return aead.encrypt(nonce, plaintext, associatedData)
            }
        }
    }

    /** Checks that there were [expected] encryptions, each with a nonce of its own. */
    suspend fun assertNoNonceUsedTwice(expected: Int) = lock.withLock {
        assertEquals(0, used.count { it.value > 1 }, "nonces used more than once with the same key")
        assertEquals(expected, used.size, "encryptions")
    }

    /** As the other form, for a run whose length depends on the threads. */
    suspend fun assertNoNonceUsedTwice() = lock.withLock {
        assertEquals(0, used.count { it.value > 1 }, "nonces used more than once with the same key")
    }
}
