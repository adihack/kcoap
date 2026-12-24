package dev.kcoap.cose

import kotlin.test.Test
import kotlin.test.assertEquals

/** Code compiled against 0.1.0 calls the signatures of 0.1.0, which source code no longer sees. */
class BinaryCompatibilityTest {
    @Test
    fun theKeyConstructorOf0_1_0MakesAnUnrestrictedKey() {
        val bytes = ByteArray::class.java
        val constructor = CoseKey::class.java.getDeclaredConstructor(
            CoseKeyType::class.java, CoseCurve::class.java, bytes, bytes, bytes, Int::class.javaObjectType,
        )
        val x = ByteArray(32) { 7 }
        val key = constructor.newInstance(CoseKeyType.OKP, CoseCurve.ED25519, x, null, null, null)
        assertEquals(CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, x), key)
        assertEquals(null, key.keyOperations)
    }
}
