package dev.kcoap.devicetests

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
import dev.kcoap.crypto.keystore.JcaPrivateKey
import dev.kcoap.crypto.keystore.StoredKeyContractTest
import dev.kcoap.crypto.keystore.StoredKeyException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * The contract of kcoap-crypto-keystore with keys in the Android KeyStore, which never leave it: made there, and read with
 * [JcaPrivateKey.load] as an app does after a restart. Bouncy Castle is the other side, as Android verifies no Ed25519 for
 * kcoap.
 */
class AndroidKeyStoreTest : StoredKeyContractTest() {
    override val software: CryptoBackend = BouncyCastleCryptoBackend(DefaultCryptoBackend())
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    // Agreeing on secrets came with Android 12, and the curves of Bernstein with Android 13.
    private val agrees = Build.VERSION.SDK_INT >= 31
    private val hasCurve25519 = Build.VERSION.SDK_INT >= 33

    override val required: Set<Enum<*>> = buildSet {
        add(SignatureAlgorithm.ES256)
        add(SignatureAlgorithm.ES384)
        if (agrees) addAll(listOf(EcdhCurve.P_256, EcdhCurve.P_384))
        if (hasCurve25519) addAll(listOf(SignatureAlgorithm.EDDSA, EcdhCurve.X25519))
    }

    override suspend fun signingKey(algorithm: SignatureAlgorithm): KeyPair? = when (algorithm) {
        SignatureAlgorithm.ES256 -> key("secp256r1", KeyProperties.PURPOSE_SIGN, KeyProperties.DIGEST_SHA256)
        SignatureAlgorithm.ES384 -> key("secp384r1", KeyProperties.PURPOSE_SIGN, KeyProperties.DIGEST_SHA384)
        SignatureAlgorithm.EDDSA ->
            if (hasCurve25519) key("ed25519", KeyProperties.PURPOSE_SIGN, KeyProperties.DIGEST_NONE) else null
        else -> null
    }

    override suspend fun agreementKey(curve: EcdhCurve): KeyPair? = when {
        !agrees -> null
        curve == EcdhCurve.P_256 -> key("secp256r1", KeyProperties.PURPOSE_AGREE_KEY)
        curve == EcdhCurve.P_384 -> key("secp384r1", KeyProperties.PURPOSE_AGREE_KEY)
        curve == EcdhCurve.X25519 && hasCurve25519 -> key("x25519", KeyProperties.PURPOSE_AGREE_KEY)
        else -> null
    }

    /** The store ties a key to its purpose and its digest, and says so with an exception that the app gets to see. */
    @Test
    fun aKeyMadeForSomethingElseIsAStoredKeyException() = real {
        val es384 = key("secp256r1", KeyProperties.PURPOSE_SIGN, KeyProperties.DIGEST_SHA384)
        val failure = assertFailsWith<StoredKeyException> {
            crypto.sign(SignatureAlgorithm.ES256, es384.privateKey, byteArrayOf(1))
        }
        assertNotNull(failure.cause)
    }

    @Test
    fun aDeletedKeyIsAStoredKeyException() = real {
        val keys = key("secp256r1", KeyProperties.PURPOSE_SIGN, KeyProperties.DIGEST_SHA256)
        assertNull((keys.privateKey as JcaPrivateKey).key.encoded, "the store gave the key out")
        val alias = "$PREFIX${aliases.get()}"
        store.deleteEntry(alias)
        assertFailsWith<StoredKeyException> { crypto.sign(SignatureAlgorithm.ES256, keys.privateKey, byteArrayOf(1)) }
        val missing = assertFailsWith<StoredKeyException> { JcaPrivateKey.load(store, alias) }
        assertEquals("The key store has no private key $alias", missing.message)
    }

    @AfterTest
    fun deleteTheKeys() {
        store.aliases().toList().filter { it.startsWith(PREFIX) }.forEach(store::deleteEntry)
    }

    private suspend fun key(curve: String, purpose: Int, digest: String? = null): KeyPair {
        val alias = "$PREFIX${aliases.incrementAndGet()}"
        val spec = KeyGenParameterSpec.Builder(alias, purpose)
            .setAlgorithmParameterSpec(ECGenParameterSpec(curve))
            .apply { digest?.let { setDigests(it) } }
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            .apply { initialize(spec) }
            .generateKeyPair()
        return JcaPrivateKey.load(store, alias)
    }

    private companion object {
        const val PREFIX = "kcoap-test-"
        val aliases = AtomicInteger()
    }
}
