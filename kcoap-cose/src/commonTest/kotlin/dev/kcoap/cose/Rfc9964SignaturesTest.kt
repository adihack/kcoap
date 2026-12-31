package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.asMap
import dev.kcoap.common.hexToBytes
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.cose.vectors.RFC_9964_EXAMPLES
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.pq.PostQuantumCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The signatures of the ML-DSA messages in RFC 9964 Appendix A.2, with the ML-DSA of `kcoap-crypto-pq`. */
class Rfc9964SignaturesTest {
    private val crypto = PostQuantumCryptoBackend(DefaultCryptoBackend())

    @Test
    fun rfc9964AppendixAMessagesVerify() = runTest {
        for (example in RFC_9964_EXAMPLES) {
            val name = example.algorithm.name
            val key = CoseKey.fromCbor(Cbor.decode(example.key.hexToBytes()).asMap())
            val message = CoseSign1.decode(example.message.hexToBytes())
            assertEquals("hello post quantum signatures", message.verify(key, crypto).decodeToString(), name)
            val failure = assertFailsWith<CoseException>(name) { message.verify(key, crypto, byteArrayOf(1)) }
            assertEquals(Reason.AUTHENTICATION, failure.reason, name)
        }
    }
}
