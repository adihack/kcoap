package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.asInt
import dev.kcoap.cbor.asMap
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.cose.vectors.RFC_9964_EXAMPLES
import dev.kcoap.crypto.SignatureAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The form of the ML-DSA messages in RFC 9964 Appendix A.2, on every target. Few platforms have ML-DSA, so the
 * signatures are for the JVM (`Rfc9964SignaturesTest`).
 */
class Rfc9964VectorsTest {
    @Test
    fun rfc9964AppendixAKeysAndMessagesAreRead() {
        assertEquals(3, RFC_9964_EXAMPLES.size)
        for (example in RFC_9964_EXAMPLES) {
            val name = example.algorithm.name
            val key = CoseKey.fromCbor(Cbor.decode(example.key.hexToBytes()).asMap())
            assertEquals(CoseKeyType.AKP, key.keyType, name)
            assertEquals(example.algorithm, key.verificationAlgorithm, name)

            val message = CoseSign1.decode(example.message.hexToBytes())
            assertEquals(example.algorithm, SignatureAlgorithm.fromCoseId(message.headers.algorithm!!.asInt()), name)
            assertEquals(key.kid!!.toHex(), message.headers.keyId!!.toHex(), name)
            val payload = "hello post quantum signatures".encodeToByteArray()
            val structure = CoseStructures.sigStructure(message.headers.encodeProtected(), ByteArray(0), payload)
            assertEquals(example.structure, structure.toHex(), name)
            assertEquals(example.message, message.encode().toHex(), name)
        }
    }
}
