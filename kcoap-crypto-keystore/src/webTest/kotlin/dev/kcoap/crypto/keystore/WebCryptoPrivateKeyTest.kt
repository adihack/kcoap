@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.kcoap.crypto.keystore

import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.await
import kotlinx.coroutines.test.TestResult
import kotlinx.coroutines.test.runTest
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.Promise
import kotlin.js.js
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** The contract with keys that WebCrypto made and does not give out, in Node.js and in browsers. */
class WebCryptoPrivateKeyTest : StoredKeyContractTest() {
    override suspend fun signingKey(algorithm: SignatureAlgorithm): KeyPair? = when (algorithm) {
        SignatureAlgorithm.ES256, SignatureAlgorithm.ES384, SignatureAlgorithm.EDDSA ->
            if (software.supports(algorithm)) WebCryptoPrivateKey.generateForSigning(algorithm) else null
        else -> null
    }

    override suspend fun agreementKey(curve: EcdhCurve): KeyPair? = when {
        curve == EcdhCurve.X448 || !software.supports(curve.keyType) -> null
        else -> WebCryptoPrivateKey.generateForKeyAgreement(curve)
    }
}

class WebCryptoKeyTest {
    private val software = DefaultCryptoBackend()
    private val crypto = KeyStoreCryptoBackend(software)

    /** What IndexedDB does with a key: a structured clone. It is still a key that nobody reads. */
    @Test
    fun aKeyThatWasStoredSignsAndIsNotReadable(): TestResult = runTest {
        val keys = WebCryptoPrivateKey.generateForSigning(SignatureAlgorithm.ES256)
        val restored = structuredClone((keys.privateKey as WebCryptoPrivateKey).key)
        assertFalse(isExtractable(restored))
        assertNotNull(rejection(exportPrivateKey(restored)).await<JsAny?>(), "the key was exported")
        val signature = crypto.sign(SignatureAlgorithm.ES256, WebCryptoPrivateKey(restored), byteArrayOf(1))
        assertTrue(software.verify(SignatureAlgorithm.ES256, keys.publicKey, byteArrayOf(1), signature))
    }

    @Test
    fun theTypeIsThatOfTheKey(): TestResult = runTest {
        val signing = WebCryptoPrivateKey.generateForSigning(SignatureAlgorithm.ES384)
        val agreeing = WebCryptoPrivateKey.generateForKeyAgreement(EcdhCurve.P_256)
        assertEquals(KeyType.P384, signing.type)
        assertEquals("WebCryptoPrivateKey(P384)", signing.privateKey.toString())
        assertEquals(KeyType.P256, agreeing.type)
    }

    /** WebCrypto ties a key to its purpose: one for ECDSA does not agree on secrets, and the other way round. */
    @Test
    fun aKeyMadeForSomethingElseIsAStoredKeyException(): TestResult = runTest {
        val signing = WebCryptoPrivateKey.generateForSigning(SignatureAlgorithm.ES256)
        val agreeing = WebCryptoPrivateKey.generateForKeyAgreement(EcdhCurve.P_256)
        val failure = assertFailsWith<StoredKeyException> {
            crypto.keyAgreement(signing.privateKey, agreeing.publicKey)
        }
        assertNotNull(failure.cause)
        assertFailsWith<StoredKeyException> {
            crypto.sign(SignatureAlgorithm.ES256, agreeing.privateKey, byteArrayOf(1))
        }
    }

    @Test
    fun whatIsNoPrivateKeyOfAKnownKindIsRefused(): TestResult = runTest {
        assertFailsWith<IllegalArgumentException> { WebCryptoPrivateKey(emptyObject()) }
        val rsa: JsAny = generateRsa().await()
        assertFailsWith<IllegalArgumentException> { WebCryptoPrivateKey(privateKeyOf(rsa)) }
        val own: JsAny = generateEcdsa().await()
        assertFailsWith<IllegalArgumentException> { WebCryptoPrivateKey(publicKeyOf(own)) }
        assertEquals(KeyType.P256, WebCryptoPrivateKey(privateKeyOf(own)).type)
        assertFailsWith<IllegalArgumentException> {
            WebCryptoPrivateKey.generateForSigning(SignatureAlgorithm.ML_DSA_44)
        }
        assertFailsWith<IllegalArgumentException> { WebCryptoPrivateKey.generateForKeyAgreement(EcdhCurve.X448) }
    }
}

private fun structuredClone(key: JsAny): JsAny = js("globalThis.structuredClone(key)")

private fun isExtractable(key: JsAny): Boolean = js("key.extractable")

private fun exportPrivateKey(key: JsAny): Promise<JsAny> = js("globalThis.crypto.subtle.exportKey('pkcs8', key)")

/** The reason why [promise] was rejected, or null if it was not. */
private fun rejection(promise: Promise<JsAny>): Promise<JsAny?> = js("promise.then(() => null, (error) => error)")

private fun emptyObject(): JsAny = js("({})")

private fun privateKeyOf(pair: JsAny): JsAny = js("pair.privateKey")

private fun publicKeyOf(pair: JsAny): JsAny = js("pair.publicKey")

private fun generateEcdsa(): Promise<JsAny> =
    js("globalThis.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])")

private fun generateRsa(): Promise<JsAny> = js(
    "globalThis.crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048, " +
        "publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify'])",
)
