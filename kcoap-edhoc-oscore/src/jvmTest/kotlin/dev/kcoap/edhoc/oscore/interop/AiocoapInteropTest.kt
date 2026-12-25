package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.coap.CoapCode
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * CoAP (RFC 7252, RFC 7959, RFC 7641, RFC 6690) and OSCORE with a provisioned context (RFC 8613) against aiocoap in both
 * roles, over UDP and over TCP (RFC 8323): the second independent peer for them after libcoap. [AiocoapEdhocInteropTest]
 * has EDHOC, and [ImpairedPathInteropTest] the same exchanges while datagrams get lost. Skipped when Docker or the image
 * is missing.
 */
internal class AiocoapInteropTest : ForeignPeerTest(Aiocoap.IMAGE) {
    private val oscore = OscorePeers(crypto, conf)

    @Test
    fun kcoapClientOverUdp() = runBlocking<Unit> { clientAgainstAiocoap("coap", isProtected = false) }

    @Test
    fun kcoapClientOverTcp() = runBlocking<Unit> { clientAgainstAiocoap("coap+tcp", isProtected = false) }

    @Test
    fun kcoapClientUnderOscoreOverUdp() = runBlocking<Unit> { clientAgainstAiocoap("coap", isProtected = true) }

    @Test
    fun kcoapClientUnderOscoreOverTcp() = runBlocking<Unit> { clientAgainstAiocoap("coap+tcp", isProtected = true) }

    @Test
    fun aiocoapClientOverUdp() = runBlocking<Unit> { aiocoapAgainstServer("coap", isProtected = false) }

    @Test
    fun aiocoapClientOverTcp() = runBlocking<Unit> { aiocoapAgainstServer("coap+tcp", isProtected = false) }

    @Test
    fun aiocoapClientUnderOscoreOverUdp() = runBlocking<Unit> { aiocoapAgainstServer("coap", isProtected = true) }

    @Test
    fun aiocoapClientUnderOscoreOverTcp() = runBlocking<Unit> { aiocoapAgainstServer("coap+tcp", isProtected = true) }

    /** The server refuses requests without OSCORE where [isProtected], so none of them went unprotected. */
    private suspend fun clientAgainstAiocoap(scheme: String, isProtected: Boolean) {
        val port = Container.freePort()
        val credentials = if (isProtected) oscore.aiocoapServer() else null
        closeAfterTest(Aiocoap.startServer(conf, port, credentials, isProtected), "aiocoap-$port")
        val server = "$scheme://127.0.0.1:$port"
        val client = newClient(if (isProtected) oscore.kcoapClient() else null)
        withTimeout(60.seconds) {
            while (!runCatching { client.ping(server) }.getOrDefault(false)) delay(50.milliseconds)
            exchangeEverything(client, server, "hello from aiocoap")
            val greeting = client.get("$server/hello") { nonConfirmable() }.payloadAsText()
            assertEquals("hello from aiocoap", greeting)
            assertEquals((1..3).map { "$it" }, List(3) { client.post("$server/tally", byteArrayOf()).payloadAsText() })
            assertEquals(CoapCode.NOT_FOUND, client.get("$server/missing").code)
            assertEquals(CoapCode.METHOD_NOT_ALLOWED, client.delete("$server/hello").code)
            val links = client.discover(server).map { it.target }
            assertTrue(links.containsAll(listOf("/hello", "/big", "/store", "/counter")), "$links")
        }
    }

    private suspend fun aiocoapAgainstServer(scheme: String, isProtected: Boolean) {
        val server = KcoapServer.start(scope, if (isProtected) oscore.kcoapServer() else null)
        cleanUps += server::close
        val base = "$scheme://127.0.0.1:${if (scheme == "coap") server.port else server.tcpPort}"
        val credentials = if (isProtected) oscore.aiocoapClient(base) else null
        val steps = arrayOf(
            "GET hello", "NON hello", "PUT store @3000", "GET store", "GET big", "POST tally x", "POST tally x",
            "OBSERVE counter 3", "GET separate", "GET missing", "GET .well-known/core",
        )
        val run = Aiocoap.client(conf, base, *steps, credentials = credentials)
        val results = run.results
        assertTrue(results.all { it.error == null }, "$run")
        assertEquals(List(2) { "2.05 [hello from kcoap]" }, results.take(2).map { "$it" })
        assertEquals("2.04", results[2].code)
        assertContentEquals(PeerRun.BIG, server.stored)
        for (body in results.slice(3..4)) assertContentEquals(PeerRun.BIG, body.payload)
        assertEquals(listOf("2.04 [1]", "2.04 [2]"), results.slice(5..6).map { "$it" })
        assertEquals(4, results[7].payloads.distinctBy { it.decodeToString() }.size, "${results[7]}")
        assertEquals("2.05 [late]", "${results[8]}")
        assertEquals("4.04", results[9].code)
        assertTrue("</big>" in results[10].text, results[10].text)
    }
}
