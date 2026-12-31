package dev.kcoap.edhoc

import dev.kcoap.cbor.CborWriter
import dev.kcoap.crypto.Hkdf
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * What the MACs of EDHOC cover besides the transcript: C_R, the credential and its identifier, and the EAD items
 * (RFC 9528 §5.3.2 and §5.4.2). The traces of RFC 9529 have no EAD, and two sides that leave it out alike agree with
 * each other, so the MACs are computed here a second time, from the text of the RFC.
 */
class EdhocAuthenticatedDataTest {
    private val backend = DefaultCryptoBackend()
    private val ead2 = EadItem(7, byteArrayOf(1, 2, 3))
    private val ead3 = EadItem(9, byteArrayOf(4))

    /** Method 3, whose Signature_or_MAC_x is the MAC itself, with EAD_2 and EAD_3. */
    private suspend fun configs() = Fixtures.configs(
        backend,
        EdhocMethod.STATIC_DH_STATIC_DH,
        CipherSuite.SUITE_0,
        initiatorEad = RecordingEadHandler(mapOf(EdhocMessage.MESSAGE_3 to listOf(ead3))),
        responderEad = RecordingEadHandler(mapOf(EdhocMessage.MESSAGE_2 to listOf(ead2))),
    )

    /** MAC_x = EDHOC_Expand( PRK, ( label, << context_x >>, 8 ), 8 ) for suite 0 (RFC 9528 §4.1.2). */
    private suspend fun mac(prk: ByteArray, label: Int, context: CborWriter): ByteArray {
        val info = CborWriter().writeInt(label).writeBytes(context.toByteArray()).writeInt(8).toByteArray()
        return Hkdf(backend, HashAlgorithm.SHA_256).expand(prk, info, 8)
    }

    @Test
    fun rfc9528Section5_3_2And5_4_2TheMacsCoverTheEadItems() = runTest {
        val (initiatorConfig, responderConfig) = configs()
        val values = RecordedValues()
        val initiator = EdhocInitiator(initiatorConfig, backend).apply { intermediateValues = values }
        val responder = EdhocResponder(responderConfig, backend)
        responder.processMessage1(initiator.createMessage1())
        initiator.processMessage2(responder.createMessage2())
        responder.processMessage3(initiator.createMessage3().bytes)

        // context_2 = << C_R, ID_CRED_R, TH_2, CRED_R, ? EAD_2 >>
        val server = responderConfig.credentials.single()
        val context2 = CborWriter().writeEncoded(responder.session!!.responderConnectionIdentifier.encode())
            .writeEncoded(server.identifier.encoded).writeBytes(values["TH_2"]).writeEncoded(server.credential.encoded)
            .writeInt(ead2.label).writeBytes(ead2.value!!)
        assertContentEquals(mac(values["PRK_3e2m"], label = 2, context2), values["MAC_2"], "MAC_2")

        // context_3 = << ID_CRED_I, TH_3, CRED_I, ? EAD_3 >>
        val client = initiatorConfig.credentials.single()
        val context3 = CborWriter()
            .writeEncoded(client.identifier.encoded).writeBytes(values["TH_3"]).writeEncoded(client.credential.encoded)
            .writeInt(ead3.label).writeBytes(ead3.value!!)
        assertContentEquals(mac(values["PRK_4e3m"], label = 6, context3), values["MAC_3"], "MAC_3")
    }

    /**
     * RFC 9528 §8.1: message_2 is encrypted with a key stream and no tag, so whoever is on the path can flip bits of
     * PLAINTEXT_2 where it chooses. Of all its fields, EAD_2 at the end included, only MAC_2 protects them.
     */
    @Test
    fun rfc9528Section8_1EveryBitOfPlaintext2IsAuthenticated() = runTest {
        for (method in listOf(EdhocMethod.SIGNATURE_SIGNATURE, EdhocMethod.STATIC_DH_STATIC_DH)) {
            val responderEad = RecordingEadHandler(mapOf(EdhocMessage.MESSAGE_2 to listOf(ead2)))
            val configs = Fixtures.configs(backend, method, CipherSuite.SUITE_0, responderEad = responderEad)
            var index = 0
            var size = 1
            while (index < size) {
                val values = RecordedValues()
                val initiator = EdhocInitiator(configs.first, backend)
                val responder = EdhocResponder(configs.second, backend).apply { intermediateValues = values }
                responder.processMessage1(initiator.createMessage1())
                val message2 = responder.createMessage2()
                size = values["PLAINTEXT_2"].size
                val position = message2.size - size + index
                message2[position] = (message2[position].toInt() xor (1 shl index % 8)).toByte()
                assertFailsWith<EdhocException>("$method, byte $index of $size") { initiator.processMessage2(message2) }
                assertEquals(EdhocPhase.ABORTED, initiator.phase)
                assertNull(initiator.peerCredential)
                index++
            }
        }
    }

    /**
     * RFC 9528 §6.3.1: after error code 2 the Initiator selects the suite it prefers among SUITES_R, whose order says
     * nothing: neither the Responder nor whoever forges its error chooses for it.
     */
    @Test
    fun rfc9528Section6_3_1TheInitiatorsOrderDecidesAmongSuitesR() = runTest {
        val credentials = listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_2).map {
            Fixtures.ccsCredential(backend, AuthenticationKind.SIGNATURE, it.signature.keyType, byteArrayOf(0x20))
        }
        val suites = listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_1, CipherSuite.SUITE_2, CipherSuite.SUITE_3)
        for (suitesR in listOf(listOf(3, 2, 1), listOf(1, 2, 3), listOf(2, 1, 99))) {
            val initiator = EdhocInitiator(
                EdhocInitiatorConfig(
                    EdhocMethod.SIGNATURE_SIGNATURE, suites, credentials, CredentialResolver { emptyList() },
                ),
                backend,
            )
            initiator.createMessage1()
            val error = assertFailsWith<EdhocPeerErrorException> {
                initiator.processMessage2(EdhocError.wrongSelectedCipherSuite(suitesR).encode())
            }
            assertEquals(CipherSuite.SUITE_1, error.retryWith, "SUITES_R $suitesR")
        }
    }

    /** RFC 9528 §3.2: the application says which methods it accepts, whatever credentials the Responder has. */
    @Test
    fun rfc9528Section3_2AMethodThatIsNotConfiguredIsRefusedThoughItCouldRun() = runTest {
        for (allowed in EdhocMethod.entries) {
            val credentials = AuthenticationKind.entries.map { kind ->
                Fixtures.ccsCredential(backend, kind, Fixtures.keyTypeFor(kind, CipherSuite.SUITE_0), byteArrayOf(0x20))
            }
            val config = EdhocResponderConfig(
                setOf(allowed), listOf(CipherSuite.SUITE_0), credentials, CredentialResolver { emptyList() },
            )
            for (method in EdhocMethod.entries) {
                val initiator = EdhocInitiator(Fixtures.configs(backend, method, CipherSuite.SUITE_0).first, backend)
                val message1 = initiator.createMessage1()
                val responder = EdhocResponder(config, backend)
                if (method == allowed) {
                    responder.processMessage1(message1)
                } else {
                    val error = assertFailsWith<EdhocException>("$method where only $allowed is allowed") {
                        responder.processMessage1(message1)
                    }
                    assertEquals("Method ${method.value} not supported", error.error.diagnostic)
                    assertEquals(EdhocPhase.ABORTED, responder.phase)
                }
            }
        }
    }
}
