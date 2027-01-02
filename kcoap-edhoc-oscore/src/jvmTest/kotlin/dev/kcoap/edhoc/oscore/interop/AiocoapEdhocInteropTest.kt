package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.coap.CoapCode
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.EadHandler
import dev.kcoap.edhoc.EadItem
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocMessage
import dev.kcoap.edhoc.oscore.EdhocIdentity
import dev.kcoap.edhoc.oscore.EdhocTransferException
import dev.kcoap.oscore.OscoreClient
import java.util.Collections
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * EDHOC over CoAP (RFC 9528 Appendix A.2), the EDHOC + OSCORE request (RFC 9668) and OSCORE with the derived context
 * against aiocoap, in both roles, over real UDP ([Aiocoap]): an implementation that shares nothing with kcoap, neither
 * its CoAP nor its OSCORE, nor its EDHOC, which is lakers'. That is method 3 with cipher suite 2, the one combination
 * lakers has, with credentials named by `kid` and sent by value.
 *
 * What aiocoap does otherwise than the RFCs say is pinned by the `upstreamAiocoap…` tests. Skipped when Docker or the
 * image is missing.
 */
internal class AiocoapEdhocInteropTest : ForeignPeerTest(Aiocoap.IMAGE) {
    private lateinit var kcoap: PeerIdentity
    private lateinit var aiocoap: PeerIdentity

    @BeforeTest
    fun createIdentities() = runBlocking {
        kcoap = PeerIdentity.create(crypto, "kcoap", byteArrayOf(0x0c))
        aiocoap = PeerIdentity.create(crypto, "aiocoap", byteArrayOf(0x05))
    }

    // ---------------------------------------------------------------- kcoap as client and Initiator

    @Test
    fun rfc9668CombinedRequestAsClientThenOscoreWithTheDerivedContext() = runBlocking<Unit> {
        val server = startAiocoap()
        val (client, security) = newClient()
        withTimeout(60.seconds) {
            val (session, protection) = handshake(client, server, listOf(kcoap), listOf(aiocoap)).runCombined()
            security.protect(client, server, protection)
            assertEquals(aiocoap.credential, session.edhoc.peerCredential)
            // The first request brings message_3, and aiocoap knows by it who asks.
            assertEquals("2.05 Content ${Aiocoap.CLIENT_NAME}", client.read("$server/whoami"))
            assertFalse(protection.isMessage3Pending())
            exchangeEverything(client, server, "hello from aiocoap")
        }
        // message_1 went alone, message_3 with the first request, and no other message carries the EDHOC option.
        val requests = requests()
        assertEquals(EDHOC_PATH, requests[0].options.path)
        assertTrue(requests[1].options.edhoc && requests[1].options.oscore != null, "${requests[1]}")
        assertTrue(requests.drop(2).none { it.options.edhoc || it.options.path == EDHOC_PATH })
    }

    @Test
    fun rfc9528AppendixA2SequentialFlowWithMessage4AsClient() = runBlocking<Unit> {
        val server = startAiocoap()
        val (client, security) = newClient()
        withTimeout(60.seconds) {
            val session = handshake(client, server, listOf(kcoap), listOf(aiocoap)).run(expectMessage4 = true)
            security.protect(client, server, OscoreClient(session.oscore))
            assertEquals("2.05 Content ${Aiocoap.CLIENT_NAME}", client.read("$server/whoami"))
            exchangeEverything(client, server, "hello from aiocoap")
        }
        assertTrue(requests().none { it.options.edhoc })
    }

    /** ID_CRED_R = { 14 : CCS } from aiocoap and ID_CRED_I = { 14 : CCS } from kcoap (RFC 9528 §3.5.3). */
    @Test
    fun rfc9528Section3_5_3CredentialsByValueAsClient() = runBlocking<Unit> {
        val server = startAiocoap(sendsByValue = true)
        val (client, security) = newClient()
        withTimeout(60.seconds) {
            val (session, protection) = handshake(client, server, listOf(kcoap.byValue), listOf(aiocoap)).runCombined()
            security.protect(client, server, protection)
            assertIs<CredentialIdentifier.Kccs>(session.edhoc.peerCredentialIdentifier)
            assertEquals("2.05 Content ${Aiocoap.CLIENT_NAME}", client.read("$server/whoami"))
        }
    }

    /** EAD_2 and EAD_4 have an item that kcoap does not know. It is not critical, so it is ignored (RFC 9528 §3.8). */
    @Test
    fun rfc9528Section3_8UnknownItemsAreIgnoredAsClient() = runBlocking<Unit> {
        val server = startAiocoap(grease = 40)
        val (client, security) = newClient()
        val items = ReceivedItems()
        withTimeout(60.seconds) {
            val handshake = handshake(client, server, listOf(kcoap), listOf(aiocoap), eadHandler = items)
            security.protect(client, server, OscoreClient(handshake.run(expectMessage4 = true).oscore))
            assertEquals("2.05 Content ${Aiocoap.CLIENT_NAME}", client.read("$server/whoami"))
        }
        assertEquals(listOf(EdhocMessage.MESSAGE_2 to grease(40), EdhocMessage.MESSAGE_4 to grease(40)), items.all)
    }

    /**
     * Pins lakers 0.6.2: when context_2 or context_3 (RFC 9528 §5.3.2, §5.4.2) has 256 bytes or more, lakers writes
     * its length into one byte, modulo 256, where the `info` of EDHOC_KDF (§4.1.2) has the two-byte length of a CBOR
     * byte string. So its MAC is not kcoap's, and the handshake fails. A credential sent by value, which is in the
     * context twice, comes near the limit, and an EAD item of 40 bytes goes over it. lakers fixed it after 0.6.2
     * (https://github.com/lake-rs/lakers/pull/429): with the next release the handshakes with 40 bytes complete and this
     * test fails: then expect them to.
     */
    @Test
    fun upstreamLakersComputesAnotherMacOverALongContext() = runBlocking<Unit> {
        for ((length, isRight) in listOf(30 to true, 40 to false)) {
            val server = startAiocoap(sendsByValue = true, grease = length)
            val (client, _) = newClient()
            withTimeout(60.seconds) {
                val result = runCatching { handshake(client, server, listOf(kcoap), listOf(aiocoap)).run() }
                assertEquals(isRight, result.isSuccess, "$length bytes: $result")
                if (!isRight) {
                    val failure = assertIs<EdhocException>(result.exceptionOrNull())
                    assertEquals("Verification of Signature_or_MAC_2 failed", failure.message)
                }
            }

            val (device, base) = startDevice(listOf(kcoap), listOf(aiocoap))
            val credentials = Aiocoap.clientCredentials(base, aiocoap, kcoap, sendsByValue = true)
            val run = Aiocoap.client(conf, base, "GET lights", credentials = credentials, grease = length)
            assertEquals(if (isRight) 1 else 0, device.lights.size, "$length bytes: ${run.log}")
            assertEquals(if (isRight) 1 else 0, device.established.size)
            closeEverything()
        }
    }

    /**
     * Pins aiocoap 0.4.18: whatever fails in EDHOC, its server answers with a plain CoAP error. By RFC 9528 §5.4.3 the
     * Responder MUST send an EDHOC error message, in an error response with Content-Format application/edhoc+cbor-seq
     * (Appendix A.2.3). kcoap says so with an [EdhocTransferException]. When aiocoap sends the error message, this test fails: then expect an
     * `EdhocPeerErrorException`.
     */
    @Test
    fun upstreamAiocoapServerAnswersAClientItDoesNotKnowWithoutAnEdhocError() = runBlocking<Unit> {
        val server = startAiocoap()
        val (client, _) = newClient()
        val stranger = PeerIdentity.create(crypto, "stranger", byteArrayOf(0x07))
        withTimeout(60.seconds) {
            val handshake = handshake(client, server, listOf(stranger), listOf(aiocoap))
            val failure = assertFailsWith<EdhocTransferException> { handshake.run() }
            val response = assertNotNull(failure.response)
            assertEquals(CoapCode.BAD_REQUEST, response.code)
            assertEquals(0, response.payloadSize)
        }
    }

    /**
     * Pins aiocoap 0.4.18: a message_1 whose selected cipher suite it does not support gets a plain 5.00. RFC 9528
     * §5.2.3 and §6.3 require error code 2 with SUITES_R, by which the client would go on with suite 2. When aiocoap names its suites,
     * the handshake completes and this test fails: then turn it into a passing one.
     */
    @Test
    fun upstreamAiocoapServerDoesNotNameItsSuites() = runBlocking<Unit> {
        val server = startAiocoap()
        val (client, _) = newClient()
        withTimeout(60.seconds) {
            val suites = listOf(CipherSuite.SUITE_3, CipherSuite.SUITE_2)
            val handshake = handshake(client, server, listOf(kcoap), listOf(aiocoap), suites = suites)
            val failure = assertFailsWith<EdhocTransferException> { handshake.run() }
            assertEquals(CoapCode.INTERNAL_SERVER_ERROR, failure.response?.code)
        }
    }

    // ---------------------------------------------------------------- kcoap as server and Responder

    @Test
    fun rfc9668CombinedRequestAsServerThenOscoreWithTheDerivedContext() = runBlocking<Unit> {
        val (device, base) = startDevice(listOf(kcoap), listOf(aiocoap))
        val credentials = Aiocoap.clientCredentials(base, aiocoap, kcoap)
        val run = Aiocoap.client(
            conf, base, "GET lights", "GET firmware", "PUT firmware @3000", "OBSERVE state 3",
            credentials = credentials, keepsContext = true,
        )
        val (lights, download, upload, states) = run.results
        assertEquals("on", lights.text, run.log)
        assertContentEquals(UdpDevice.firmware, download.payload)
        assertEquals("2.04", upload.code)
        assertContentEquals(PeerRun.BIG, device.uploads.single())
        assertEquals(4, states.payloads.size)
        assertEquals(states.payloads.map { it.decodeToString() }.distinct().size, 4, "$states")

        val identity = assertIs<EdhocIdentity>(device.lights.single().identity)
        assertEquals(aiocoap.credential, identity.peerCredential)
        // One message_1 to the EDHOC resource; message_3 came with the first protected request, and only there.
        val arrivals = device.security.arrivals.map { it.arrived }
        assertEquals(1, arrivals.count { it.options.path == EDHOC_PATH })
        assertEquals(listOf(1), arrivals.indices.filter { arrivals[it].options.edhoc })
        assertEquals(1, device.established.size)
    }

    @Test
    fun rfc9528AppendixA2SequentialFlowWithMessage4AsServer() = runBlocking<Unit> {
        val (device, base) = startDevice(listOf(kcoap), listOf(aiocoap), sendMessage4 = true)
        val credentials = Aiocoap.clientCredentials(base, aiocoap, kcoap, usesCombinedRequest = false)
        val run = Aiocoap.client(conf, base, "GET lights", "GET hello", credentials = credentials, keepsContext = true)
        assertEquals(listOf("on", "device"), run.results.map { it.text }, run.log)
        val arrivals = device.security.arrivals.map { it.arrived }
        assertEquals(2, arrivals.count { it.options.path == EDHOC_PATH })
        assertTrue(arrivals.none { it.options.edhoc })
    }

    /** ID_CRED_I = { 14 : CCS } from aiocoap and ID_CRED_R = { 14 : CCS } from kcoap (RFC 9528 §3.5.3). */
    @Test
    fun rfc9528Section3_5_3CredentialsByValueAsServer() = runBlocking<Unit> {
        val (device, base) = startDevice(listOf(kcoap.byValue), listOf(aiocoap))
        val credentials = Aiocoap.clientCredentials(base, aiocoap, kcoap, sendsByValue = true)
        val run = Aiocoap.client(conf, base, "GET lights", credentials = credentials)
        assertEquals("on", run.results.single().text, run.log)
        val identity = assertIs<EdhocIdentity>(device.lights.single().identity)
        assertIs<CredentialIdentifier.Kccs>(identity.peerCredentialIdentifier)
    }

    /** The same of EAD_1, which also asks for the credential by value (label 15), and EAD_3 (RFC 9528 §3.8). */
    @Test
    fun rfc9528Section3_8UnknownItemsAreIgnoredAsServer() = runBlocking<Unit> {
        val items = ReceivedItems()
        val (device, base) = startDevice(listOf(kcoap), listOf(aiocoap), eadHandler = items)
        val credentials = Aiocoap.clientCredentials(base, aiocoap, kcoap)
        val run = Aiocoap.client(conf, base, "GET lights", credentials = credentials, grease = 40)
        assertEquals("on", run.results.single().text, run.log)
        assertEquals(1, device.established.size)
        val expected = listOf(
            EdhocMessage.MESSAGE_1 to EadItem(15),
            EdhocMessage.MESSAGE_1 to grease(40),
            EdhocMessage.MESSAGE_3 to grease(40),
        )
        assertEquals(expected, items.all)
    }

    /**
     * Pins aiocoap 0.4.18: its client runs EDHOC again for every request, since it keeps the context under another
     * object than the one it looks in (`TransportOSCORE._established_context`). kcoap serves each under its own
     * context, and all of them stay valid. When aiocoap keeps its context, there is one session and this test fails: then
     * drop it, and `--keep-context` of `interop/aiocoap/peer/client.py`.
     */
    @Test
    fun upstreamAiocoapClientRunsEdhocForEveryRequest() = runBlocking<Unit> {
        val (device, base) = startDevice(listOf(kcoap), listOf(aiocoap))
        val credentials = Aiocoap.clientCredentials(base, aiocoap, kcoap)
        val run = Aiocoap.client(conf, base, "GET lights", "GET lights", "GET lights", credentials = credentials)
        assertEquals(listOf("on", "on", "on"), run.results.map { it.text }, run.log)
        assertEquals(3, device.established.size)
        assertEquals(3, device.lights.map { assertIs<EdhocIdentity>(it.identity).oscore }.distinct().size)
    }

    /** A client kcoap does not know gets the EDHOC error of RFC 9528 Appendix A.2.3, and nothing is served. */
    @Test
    fun aClientThatKcoapDoesNotKnowIsRefused() = runBlocking<Unit> {
        val (device, base) = startDevice(listOf(kcoap), listOf(aiocoap))
        val stranger = PeerIdentity.create(crypto, "stranger", byteArrayOf(0x07))
        val credentials = Aiocoap.clientCredentials(base, stranger, kcoap)
        val run = Aiocoap.client(conf, base, "GET lights", credentials = credentials)
        assertNotNull(run.results.single().error, "$run")
        assertTrue(device.lights.isEmpty() && device.established.isEmpty())
    }

    // ---------------------------------------------------------------- set-up

    /** What the peer's `--grease` puts into an EAD field. */
    private fun grease(length: Int) = EadItem(44975, ByteArray(length))

    /** Knows no EAD item, and keeps those it is asked about. */
    private class ReceivedItems : EadHandler {
        val all: MutableList<Pair<EdhocMessage, EadItem>> = Collections.synchronizedList(mutableListOf())

        override suspend fun consume(message: EdhocMessage, item: EadItem): Boolean {
            all += message to item
            return false
        }
    }

    private suspend fun startAiocoap(sendsByValue: Boolean = false, grease: Int? = null): String {
        val port = Container.freePort()
        val credentials = Aiocoap.serverCredentials(port, aiocoap, kcoap, sendsByValue)
        val server = Aiocoap.startServer(conf, port, credentials, isProtected = true, grease = grease)
        closeAfterTest(server, "aiocoap-$port")
        return "coap://127.0.0.1:$port"
    }
}
