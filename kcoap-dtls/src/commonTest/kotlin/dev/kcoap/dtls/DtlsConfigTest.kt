package dev.kcoap.dtls

import dev.kcoap.crypto.CertificateRefusal
import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.CertificateValidator
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.SecurityMode
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class DtlsConfigTest {
    private val pskStore = object : PskStore {
        override suspend fun keyFor(identity: ByteArray): ByteArray? = null

        override suspend fun credentialFor(peer: Endpoint, identityHint: ByteArray?): PskCredential? = null
    }

    private val rawPublicKey = DtlsLocalCredential(TestCredentials.p256Key(), TestCredentials.p256Spki())
    private val withCertificate = DtlsLocalCredential(
        TestCredentials.p256Key(),
        TestCredentials.p256Spki(),
        listOf(TestCredentials.certificate(TestCredentials.p256Spki())),
    )

    private val pskOnly = DtlsCredentials(preSharedKeys = pskStore)

    @Test
    fun rfc7925Defaults() {
        val config = DtlsConfig(setOf(SecurityMode.PRE_SHARED_KEY), pskOnly)
        assertEquals(9.seconds, config.initialRetransmissionTimeout)
        assertEquals(60.seconds, config.maxRetransmissionTimeout)
        assertEquals(DtlsCipherSuite.entries, config.cipherSuites)
        assertNull(config.connectionIdLength)
        assertNull(config.maxFragmentLength)
        assertTrue(config.cookieExchange)
    }

    @Test
    fun noSecIsNotADtlsMode() {
        assertFailsWith<IllegalArgumentException> { DtlsConfig(emptySet(), pskOnly) }
        assertFailsWith<IllegalArgumentException> { DtlsConfig(setOf(SecurityMode.NO_SEC), pskOnly) }
    }

    @Test
    fun eachModeNeedsASuite() {
        assertFailsWith<IllegalArgumentException> {
            DtlsConfig(
                setOf(SecurityMode.PRE_SHARED_KEY),
                pskOnly,
                cipherSuites = listOf(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8),
            )
        }
    }

    @Test
    fun eachModeNeedsItsCredentials() {
        assertFailsWith<IllegalArgumentException> { DtlsConfig(setOf(SecurityMode.PRE_SHARED_KEY), DtlsCredentials()) }
        assertFailsWith<IllegalArgumentException> {
            DtlsConfig(setOf(SecurityMode.RAW_PUBLIC_KEY), DtlsCredentials(localCredential = rawPublicKey))
        }
        DtlsConfig(
            setOf(SecurityMode.RAW_PUBLIC_KEY),
            DtlsCredentials(localCredential = rawPublicKey, rawPublicKeyTrust = RawPublicKeyTrust { _, _ -> true }),
        )
        val validator = CertificateValidator {
            CertificateValidation.Refused(CertificateRefusal.OTHER, "a configuration does not ask")
        }
        assertFailsWith<IllegalArgumentException> {
            DtlsConfig(
                setOf(SecurityMode.CERTIFICATE),
                DtlsCredentials(localCredential = rawPublicKey, certificateValidator = validator),
            )
        }
        DtlsConfig(
            setOf(SecurityMode.CERTIFICATE),
            DtlsCredentials(localCredential = withCertificate, certificateValidator = validator),
        )
    }

    @Test
    fun rejectsInvalidLimits() {
        assertFailsWith<IllegalArgumentException> {
            DtlsConfig(setOf(SecurityMode.PRE_SHARED_KEY), pskOnly, maxFragmentLength = 1000)
        }
        assertFailsWith<IllegalArgumentException> {
            DtlsConfig(setOf(SecurityMode.PRE_SHARED_KEY), pskOnly, connectionIdLength = 256)
        }
        assertFailsWith<IllegalArgumentException> {
            DtlsConfig(
                setOf(SecurityMode.PRE_SHARED_KEY),
                pskOnly,
                initialRetransmissionTimeout = 10.seconds,
                maxRetransmissionTimeout = 5.seconds,
            )
        }
        DtlsConfig(setOf(SecurityMode.PRE_SHARED_KEY), pskOnly, maxFragmentLength = 512, connectionIdLength = 0)
    }
}
