package dev.kcoap.cose

import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

/** The examples of this module's README, with nothing around them but what they take for granted. */
class ReadmeExamplesTest {
    private val crypto = DefaultCryptoBackend()

    @Test
    fun aSignedMessage() = runTest {
        val payload = "payload".encodeToByteArray()
        val keys = crypto.generateKeyPair(KeyType.ED25519)
        val publicKey = coseKeyOf(keys, CoseCurve.ED25519)
        assertContentEquals(payload, signedAndVerified(payload, keys, publicKey))
    }

    private suspend fun signedAndVerified(
        content: ByteArray,
        keys: KeyPair,
        publicKey: CoseKey,
    ): ByteArray {
        val bytes = CoseSign1.sign(content, keys.privateKey, crypto).encode()
        // On the other side, which knows the signer's public key, a CoseKey:
        val payload = CoseSign1.decode(bytes).verify(publicKey, crypto)
        return payload
    }

    @Test
    fun aTokenIsIssuedAndValidated() = runTest {
        val now = Clock.System.now()
        val issuerKeys = crypto.generateKeyPair(KeyType.ED25519)
        val issuerPublicKey = coseKeyOf(issuerKeys, CoseCurve.ED25519)
        val devicePublicKey = coseKeyOf(crypto.generateKeyPair(KeyType.ED25519), CoseCurve.ED25519)
        val inventory = setOf("device-17")
        val used = mutableListOf<CwtClaimsSet>()
        fun use(claims: CwtClaimsSet) = used.plusAssign(claims)
        fun log(detail: String): Unit = throw AssertionError(detail)

        // The issuer, once for each device, whose public key it was given:
        val claims = CwtClaimsSet(
            subject = "device-17", confirmationKey = devicePublicKey, issuer = "fleet.example",
            audience = listOf("gateway.example"), issuedAt = now, expirationTime = now + 30.days,
        )
        val token = Cwt.sign(claims, issuerKeys.privateKey, crypto).encode()

        // The receiver, which knows the issuer's public key and no device:
        val validator = TrustedIssuers(
            crypto,
            issuers = listOf(CwtIssuer("fleet.example", issuerPublicKey)),
            audience = "gateway.example",
            subject = ExpectedSubject { it.subject in inventory },
        )
        when (val answer = validator.validate(token)) {
            is CwtValidation.Trusted -> use(answer.claims)
            is CwtValidation.Refused -> log(answer.detail) // and nothing about it to the peer
        }
        assertEquals(devicePublicKey, used.single().confirmationKey)
    }
}
