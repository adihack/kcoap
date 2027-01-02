package dev.kcoap.crypto.keystore

import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.x509.CertificateFormatException
import dev.kcoap.crypto.x509.TestIssuer
import kotlinx.coroutines.test.TestResult
import kotlinx.coroutines.test.runTest
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Provider
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The contract with the keys of the platform's own providers: the JDK's, and on a device Conscrypt's. */
class JcaPrivateKeyTest : StoredKeyContractTest() {
    override suspend fun signingKey(algorithm: SignatureAlgorithm): KeyPair? = when (algorithm) {
        SignatureAlgorithm.ES256 -> onCurve("secp256r1")
        SignatureAlgorithm.ES384 -> onCurve("secp384r1")
        SignatureAlgorithm.EDDSA -> named("Ed25519", KeyType.ED25519)
        else -> null
    }

    override suspend fun agreementKey(curve: EcdhCurve): KeyPair? = when (curve) {
        EcdhCurve.P_256 -> onCurve("secp256r1")
        EcdhCurve.P_384 -> onCurve("secp384r1")
        EcdhCurve.X25519 -> named("X25519", KeyType.X25519)
        EcdhCurve.X448 -> named("X448", KeyType.X448)
    }

    private fun onCurve(name: String): KeyPair = of(
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(name)) }.generateKeyPair(),
    )

    // Asked first: on Android the name Ed25519 alone leads to the generator of the Android KeyStore.
    private suspend fun named(algorithm: String, type: KeyType): KeyPair? =
        if (software.supports(type)) of(KeyPairGenerator.getInstance(algorithm).generateKeyPair()) else null

    private fun of(keys: java.security.KeyPair): KeyPair = JcaPrivateKey.of(keys.private, keys.public)
}

/** Ways into a [JcaPrivateKey], and what comes out when the store refuses. */
class JcaKeyStoreTest {
    private val software = DefaultCryptoBackend()
    private val crypto = KeyStoreCryptoBackend(software)
    private val password = "changeit".toCharArray()

    @Test
    fun aKeyComesOutOfAKeyStoreWithThePublicKeyOfItsCertificate(): TestResult = runTest {
        val own = ecKeys("secp256r1")
        val keys = JcaPrivateKey.load(storeWith(own, "gateway"), "gateway", password)
        assertEquals(KeyType.P256, keys.type)
        assertContentEquals(JcaPrivateKey.of(own.private, own.public).publicKey, keys.publicKey)
        assertEquals("JcaPrivateKey(P256)", keys.privateKey.toString())
        val signature = crypto.sign(SignatureAlgorithm.ES256, keys.privateKey, byteArrayOf(1))
        assertTrue(software.verify(SignatureAlgorithm.ES256, keys.publicKey, byteArrayOf(1), signature))
    }

    @Test
    fun whatTheKeyStoreDoesNotGiveOutIsAStoredKeyException(): TestResult = runTest {
        val store = storeWith(ecKeys("secp256r1"), "gateway")
        val missing = assertFailsWith<StoredKeyException> { JcaPrivateKey.load(store, "other", password) }
        assertEquals("The key store has no private key other", missing.message)
        store.setCertificateEntry("authority", store.getCertificate("gateway"))
        assertFailsWith<StoredKeyException> { JcaPrivateKey.load(store, "authority", password) }
    }

    @Test
    fun aWrongPasswordIsAStoredKeyException(): TestResult = runTest {
        val store = storeWith(ecKeys("secp256r1"), "gateway")
        val locked = assertFailsWith<StoredKeyException> {
            JcaPrivateKey.load(store, "gateway", "wrong".toCharArray())
        }
        assertIs<GeneralSecurityException>(locked.cause)
    }

    /** Android's provider BC is one: it lists signatures with ECDSA, and throws when asked for them. */
    @Test
    fun aProviderThatDoesNotSignLeavesItToTheOthers(): TestResult = runTest {
        @Suppress("DEPRECATION") // Android has only the constructor with a number.
        val empty = object : Provider("Empty", 1.0, "nothing") {}
        val own = ecKeys("secp256r1")
        val keys = JcaPrivateKey.of(own.private, own.public, empty)
        val signature = crypto.sign(SignatureAlgorithm.ES256, keys.privateKey, byteArrayOf(1))
        assertTrue(software.verify(SignatureAlgorithm.ES256, keys.publicKey, byteArrayOf(1), signature))
        val peer = software.generateKeyPair(KeyType.P256)
        assertContentEquals(
            software.keyAgreement(peer.privateKey, keys.publicKey),
            crypto.keyAgreement(keys.privateKey, peer.publicKey),
        )
    }

    /** As with a key that needs the user to unlock the device first: the application finds the platform's own exception. */
    @Test
    fun aKeyThatTheProviderRefusesIsAStoredKeyException(): TestResult = runTest {
        val opaque = object : java.security.PrivateKey {
            override fun getAlgorithm() = "EC"

            override fun getFormat(): String? = null

            override fun getEncoded(): ByteArray? = null
        }
        val key = JcaPrivateKey(KeyType.P256, opaque)
        assertSame(opaque, key.key)
        val failure = assertFailsWith<StoredKeyException> {
            crypto.sign(SignatureAlgorithm.ES256, key, byteArrayOf(1))
        }
        assertIs<InvalidKeyException>(failure.cause)
        val peer = software.generateKeyPair(KeyType.P256).publicKey
        assertFailsWith<StoredKeyException> { crypto.keyAgreement(key, peer) }
    }

    @Test
    fun anRsaKeyIsOfNoUse() {
        val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        assertFailsWith<CertificateFormatException> { JcaPrivateKey.of(keys.private, keys.public) }
    }

    /** A provider that is not installed, as that of a token: without it nothing knows what to do with ML-DSA here. */
    @Test
    fun theGivenProviderComesFirst(): TestResult = runTest {
        val provider = BouncyCastleProvider()
        for (algorithm in SignatureAlgorithm.entries.filter { it.name.startsWith("ML_DSA") }) {
            val name = algorithm.name.replace('_', '-')
            val own = KeyPairGenerator.getInstance(name, provider).generateKeyPair()
            val keys = JcaPrivateKey.of(own.private, own.public, provider)
            assertEquals(algorithm.keyType, keys.type)
            val signature = crypto.sign(algorithm, keys.privateKey, byteArrayOf(1, 2))
            val verifier = java.security.Signature.getInstance(name, provider)
            verifier.initVerify(own.public)
            verifier.update(byteArrayOf(1, 2))
            assertTrue(verifier.verify(signature), name)
        }
        val own = KeyPairGenerator.getInstance("EC", provider).apply { initialize(256) }.generateKeyPair()
        val keys = JcaPrivateKey.of(own.private, own.public, provider)
        val peer = software.generateKeyPair(KeyType.P256)
        assertContentEquals(
            software.keyAgreement(peer.privateKey, keys.publicKey),
            crypto.keyAgreement(keys.privateKey, peer.publicKey),
        )
    }

    private fun ecKeys(curve: String): java.security.KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private suspend fun storeWith(keys: java.security.KeyPair, alias: String): KeyStore {
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(certificateOf(JcaPrivateKey.of(keys.private, keys.public)).inputStream())
        return KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry(alias, keys.private, password, arrayOf(certificate))
        }
    }

    private suspend fun certificateOf(keys: KeyPair): ByteArray = TestIssuer.root(software).issue("device", keys)
}
