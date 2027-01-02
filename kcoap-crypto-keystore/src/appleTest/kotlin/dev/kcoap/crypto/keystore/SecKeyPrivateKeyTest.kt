@file:OptIn(ExperimentalForeignApi::class)

package dev.kcoap.crypto.keystore

import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import kotlinx.coroutines.test.TestResult
import kotlinx.coroutines.test.runTest
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFDictionarySetValue
import platform.CoreFoundation.CFErrorRefVar
import platform.CoreFoundation.CFNumberCreate
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFStringRef
import platform.CoreFoundation.kCFNumberIntType
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Security.SecKeyCopyPublicKey
import platform.Security.SecKeyCreateRandomKey
import platform.Security.SecKeyRef
import platform.Security.kSecAttrKeySizeInBits
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeECSECPrimeRandom
import platform.Security.kSecAttrKeyTypeRSA
import kotlin.native.runtime.GC
import kotlin.native.runtime.NativeRuntimeApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * The contract with keys of the Security framework. They are in memory: the Keychain refuses a test program, which has no
 * entitlements, and CI's machines have no Secure Enclave. Keys from there are used through the same functions.
 */
class SecKeyPrivateKeyTest : StoredKeyContractTest() {
    override suspend fun signingKey(algorithm: SignatureAlgorithm): KeyPair? = when (algorithm) {
        SignatureAlgorithm.ES256 -> pair(256)
        SignatureAlgorithm.ES384 -> pair(384)
        else -> null
    }

    override suspend fun agreementKey(curve: EcdhCurve): KeyPair? = when (curve) {
        EcdhCurve.P_256 -> pair(256)
        EcdhCurve.P_384 -> pair(384)
        else -> null
    }

    override val required: Set<Enum<*>> = setOf(
        SignatureAlgorithm.ES256, SignatureAlgorithm.ES384, EcdhCurve.P_256, EcdhCurve.P_384,
    )

    @Test
    fun theTypeIsThatOfTheKey() {
        assertEquals(KeyType.P256, pair(256).type)
        assertEquals("SecKeyPrivateKey(P384)", pair(384).privateKey.toString())
    }

    @Test
    fun aKeyOfAnotherKindIsRefused() {
        withKey(kSecAttrKeyTypeRSA, 2048) { key -> assertFailsWith<IllegalArgumentException> { SecKeyPrivateKey(key) } }
        withKey(kSecAttrKeyTypeECSECPrimeRandom, 521) { key ->
            assertFailsWith<IllegalArgumentException> { SecKeyPrivateKey.of(key) }
        }
    }

    /** The framework's error is the cause: with it an application tells a user who said no from a key that is gone. */
    @Test
    fun whatTheFrameworkRefusesIsAStoredKeyException(): TestResult = runTest {
        // A public key passes for a key, since it has a public half, and cannot sign.
        val key = withKey(kSecAttrKeyTypeECSECPrimeRandom, 256) { key ->
            val publicKey = checkNotNull(SecKeyCopyPublicKey(key))
            SecKeyPrivateKey(publicKey).also { CFRelease(publicKey) }
        }
        val failure = assertFailsWith<StoredKeyException> {
            crypto.sign(SignatureAlgorithm.ES256, key, byteArrayOf(1))
        }
        val cause = assertIs<SecKeyException>(failure.cause)
        assertTrue(cause.error.domain!!.isNotEmpty())
        assertFailsWith<StoredKeyException> {
            crypto.keyAgreement(key, software.generateKeyPair(KeyType.P256).publicKey)
        }
    }

    /** The reference is this object's own: the caller has released its one long before, and a collection is no end. */
    @OptIn(NativeRuntimeApi::class)
    @Test
    fun theKeyLivesAsLongAsItsObject(): TestResult = runTest {
        val kept = pair(256)
        repeat(50) { pair(256) }
        GC.collect()
        val signature = crypto.sign(SignatureAlgorithm.ES256, kept.privateKey, byteArrayOf(1))
        assertTrue(software.verify(SignatureAlgorithm.ES256, kept.publicKey, byteArrayOf(1), signature))
    }

    private fun pair(bits: Int): KeyPair = withKey(kSecAttrKeyTypeECSECPrimeRandom, bits) { SecKeyPrivateKey.of(it) }

    /** Runs [block] with a new key, and releases the reference to it that the framework gave out. */
    private fun <T> withKey(type: CFStringRef?, bits: Int, block: (SecKeyRef) -> T): T = memScoped {
        val attributes = CFDictionaryCreateMutable(
            null, 0, kCFTypeDictionaryKeyCallBacks.ptr, kCFTypeDictionaryValueCallBacks.ptr,
        )
        val size = CFNumberCreate(null, kCFNumberIntType, alloc<IntVar>().apply { value = bits }.ptr)
        CFDictionarySetValue(attributes, kSecAttrKeyType, type)
        CFDictionarySetValue(attributes, kSecAttrKeySizeInBits, size)
        val error = alloc<CFErrorRefVar>()
        val key = SecKeyCreateRandomKey(attributes, error.ptr)
        CFRelease(attributes)
        CFRelease(size)
        checkNotNull(key) { "The framework made no key of $bits bits" }
        try {
            block(key)
        } finally {
            CFRelease(key)
        }
    }
}
