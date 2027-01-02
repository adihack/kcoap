package dev.kcoap.crypto.keystore

import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocResponder
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.LocalCredential
import dev.kcoap.edhoc.TrustedCredentials
import kotlinx.coroutines.test.TestResult
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

/**
 * What every kind of [StoredPrivateKey] must do, against the same operations in software: its signatures verify, its
 * secrets are those of the other side, and an EDHOC handshake passes with it. Each store's test extends it.
 */
abstract class StoredKeyContractTest {
    protected open val software: CryptoBackend = DefaultCryptoBackend()
    protected val crypto: CryptoBackend by lazy { KeyStoreCryptoBackend(software) }

    /** A new key of the store that signs, or null where the store does not have the algorithm. */
    protected abstract suspend fun signingKey(algorithm: SignatureAlgorithm): KeyPair?

    /** A new key of the store for Diffie-Hellman, or null where the store does not have the curve. */
    protected abstract suspend fun agreementKey(curve: EcdhCurve): KeyPair?

    /** What the store must have here, so that a test of nothing does not pass. */
    protected open val required: Set<Enum<*>> = setOf(SignatureAlgorithm.ES256, EcdhCurve.P_256)

    /** DER writes r and s without their leading zeros, so several signatures of a kind have several lengths. */
    @Test
    fun signaturesVerify(): TestResult = runTest(timeout = 3.minutes) {
        forEachKey(SignatureAlgorithm.entries, ::signingKey) { algorithm, keys ->
            assertEquals(algorithm.keyType, keys.type)
            for (size in listOf(0, 1, 100, 300, 5000)) {
                val data = ByteArray(size) { (it * 7).toByte() }
                val signature = crypto.sign(algorithm, keys.privateKey, data)
                assertEquals(algorithm.signatureLength, signature.size)
                if (size == 0 && !verifiesOverNothing(algorithm)) continue
                assertTrue(software.verify(algorithm, keys.publicKey, data, signature), "$algorithm over $size bytes")
            }
        }
    }

    @Test
    fun secretsAreThoseOfTheOtherSide(): TestResult = runTest(timeout = 3.minutes) {
        forEachKey(EcdhCurve.entries, ::agreementKey) { curve, keys ->
            assertEquals(curve.keyType, keys.type)
            repeat(3) {
                val peer = software.generateKeyPair(curve.keyType)
                assertContentEquals(
                    software.keyAgreement(peer.privateKey, keys.publicKey),
                    crypto.keyAgreement(keys.privateKey, peer.publicKey),
                    "$curve",
                )
            }
        }
    }

    /** No store gets to see such a key: a point beside the curve, one of low order, half a key. */
    @Test
    fun aPeerKeyThatIsNoneIsRefused(): TestResult = runTest(timeout = 3.minutes) {
        forEachKey(EcdhCurve.entries, ::agreementKey) { curve, keys ->
            val length = curve.keyType.publicKeyLength
            val wrong = when (curve) {
                EcdhCurve.P_256, EcdhCurve.P_384 ->
                    keys.publicKey.also { it[length - 1] = (it[length - 1] + 1).toByte() }
                EcdhCurve.X25519, EcdhCurve.X448 -> ByteArray(length)
            }
            if (curve == EcdhCurve.P_256 || curve == EcdhCurve.P_384) {
                assertFailsWith<IllegalArgumentException>("$curve") { crypto.keyAgreement(keys.privateKey, wrong) }
            } else {
                // A store may refuse the key of low order itself.
                assertFailsWith<Exception>("$curve") { crypto.keyAgreement(keys.privateKey, wrong) }
            }
            assertFailsWith<IllegalArgumentException> {
                crypto.keyAgreement(keys.privateKey, ByteArray(length / 2) { 4 })
            }
        }
    }

    /** Method 0, for which a store only has to sign. The same keys serve the next handshake too. */
    @Test
    fun edhocAuthenticatesWithAStoredSignature(): TestResult = runTest(timeout = 3.minutes) {
        val initiator = credential(checkNotNull(signingKey(SignatureAlgorithm.ES256)), 1, LocalCredential::signature)
        val responder = credential(checkNotNull(signingKey(SignatureAlgorithm.ES256)), 2, LocalCredential::signature)
        repeat(2) { handshake(EdhocMethod.SIGNATURE_SIGNATURE, initiator, responder) }
    }

    /** Method 3, where the store agrees on a secret with the ephemeral key of the other side. */
    @Test
    fun edhocAuthenticatesWithAStoredDiffieHellmanKey(): TestResult = runTest(timeout = 3.minutes) {
        val keys = listOf(agreementKey(EcdhCurve.P_256), agreementKey(EcdhCurve.P_256))
        if (EcdhCurve.P_256 !in required && null in keys) return@runTest
        val (initiator, responder) = keys.mapIndexed { index, pair ->
            credential(checkNotNull(pair), index + 1, LocalCredential::staticDiffieHellman)
        }
        repeat(2) { handshake(EdhocMethod.STATIC_DH_STATIC_DH, initiator, responder) }
    }

    /** Whether the platform verifies what it signed over an empty message itself: Safari does not with Ed25519. */
    private suspend fun verifiesOverNothing(algorithm: SignatureAlgorithm): Boolean {
        val keys = software.generateKeyPair(algorithm.keyType)
        val signature = software.sign(algorithm, keys.privateKey, ByteArray(0))
        return software.verify(algorithm, keys.publicKey, ByteArray(0), signature)
    }

    private suspend fun handshake(method: EdhocMethod, ours: LocalCredential, theirs: LocalCredential) {
        val initiator = EdhocInitiator(
            EdhocInitiatorConfig(
                method = method,
                cipherSuites = listOf(CipherSuite.SUITE_2),
                credentials = listOf(ours),
                credentialResolver = TrustedCredentials(crypto, listOf(theirs.credential)),
            ),
            crypto,
        )
        val responder = EdhocResponder(
            EdhocResponderConfig(
                methods = setOf(method),
                cipherSuites = listOf(CipherSuite.SUITE_2),
                credentials = listOf(theirs),
                credentialResolver = TrustedCredentials(crypto, listOf(ours.credential)),
            ),
            crypto,
        )
        responder.processMessage1(initiator.createMessage1())
        initiator.processMessage2(responder.createMessage2())
        val (message3, session) = initiator.createMessage3()
        val other = responder.processMessage3(message3)
        assertContentEquals(session.prkOut(), other.prkOut())
    }

    private fun credential(
        keys: KeyPair,
        kid: Int,
        kind: (AuthenticationCredential, CredentialIdentifier, PrivateKey) -> LocalCredential,
    ): LocalCredential {
        assertEquals(KeyType.P256, keys.type)
        val (x, y) = keys.publicKey.copyOfRange(1, 33) to keys.publicKey.copyOfRange(33, 65)
        val id = byteArrayOf(kid.toByte())
        val key = CoseKey(CoseKeyType.EC2, CoseCurve.P_256, x, y, kid = id)
        val credential = AuthenticationCredential.ccs(CwtClaimsSet("device $kid", key))
        return kind(credential, CredentialIdentifier.KeyId(id), keys.privateKey)
    }

    private suspend fun <E : Enum<E>> forEachKey(
        kinds: List<E>,
        generate: suspend (E) -> KeyPair?,
        check: suspend (E, KeyPair) -> Unit,
    ) {
        val tested = kinds.filter { kind -> generate(kind)?.also { check(kind, it) } != null }
        val missing = required.filter { it::class == kinds.first()::class } - tested.toSet()
        assertEquals(emptyList(), missing, "the store lacks what it should have here")
    }
}
