package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.edhoc.oscore.EdhocIdentity
import dev.kcoap.edhoc.oscore.PeerSecurity
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Foreign peers over a path that loses, duplicates, delays and reorders datagrams ([ImpairedPath]), in both roles, with
 * and without OSCORE: what RFC 7252 §4.2 and §4.5 (retransmission, and duplicates answered without running a request
 * again), RFC 7959 and RFC 7641 (the order of notifications) promise only shows when messages go missing, and two sides
 * that are both kcoap could agree on the same mistake. libcoap v4.3.5b and aiocoap are the peers, and aiocoap runs EDHOC
 * with the EDHOC + OSCORE request (RFC 9668) over the same path.
 *
 * aiocoap gets through everything at the first attempt. libcoap does not answer a message that comes twice as RFC 7252
 * §4.5 describes; the `upstreamLibcoap…` tests pin what it does instead, each with one fault made on purpose, and the
 * others repeat what such a fault broke ([insist]).
 *
 * ACK_TIMEOUT is 0.4 s where a side lets the test choose it, so that a lost message costs little; `coap-client` and
 * `coap-server` have the 2 s of RFC 7252 §4.8. Skipped when Docker or an image is missing.
 */
internal class ImpairedPathInteropTest : ForeignPeerTest(LibcoapProxy.IMAGE, Aiocoap.IMAGE) {
    private val oscore = OscorePeers(crypto, conf)
    private val fast = TransmissionParameters(ackTimeout = ACK_TIMEOUT, nstart = 4)

    // ---------------------------------------------------------------- kcoap as client

    @Test
    fun kcoapClientAgainstAiocoap() = runBlocking<Unit> { clientAgainstAiocoap(seed = 1, isProtected = false) }

    @Test
    fun kcoapClientAgainstAiocoapUnderOscore() = runBlocking<Unit> {
        clientAgainstAiocoap(seed = 2, isProtected = true)
    }

    @Test
    fun kcoapClientAgainstLibcoap() = runBlocking<Unit> { clientAgainstLibcoap(seed = 3, isProtected = false) }

    @Test
    fun kcoapClientAgainstLibcoapUnderOscore() = runBlocking<Unit> {
        clientAgainstLibcoap(seed = 4, isProtected = true)
    }

    /** message_1 and the EDHOC + OSCORE request get lost and arrive twice, and there is one session all the same. */
    @Test
    fun rfc9668CombinedRequestAsClientAgainstAiocoap() = runBlocking<Unit> {
        val kcoap = PeerIdentity.create(crypto, "kcoap", byteArrayOf(0x0c))
        val aiocoap = PeerIdentity.create(crypto, "aiocoap", byteArrayOf(0x05))
        val port = Container.freePort()
        val credentials = Aiocoap.serverCredentials(port, aiocoap, kcoap)
        val peer = Aiocoap.startServer(conf, port, credentials, isProtected = true, ackTimeout = ACK_TIMEOUT)
        closeAfterTest(peer, "impaired-edhoc-$port")
        val path = path(port, seed = 5)
        val server = "coap://127.0.0.1:${path.port}"
        repeat(4) {
            val security = PeerSecurity()
            val client = newClient(security, parameters = fast)
            withTimeout(LIMIT) {
                val (_, protection) = handshake(client, server, listOf(kcoap), listOf(aiocoap)).runCombined()
                security.protect(client, server, protection)
                assertEquals("2.05 Content ${Aiocoap.CLIENT_NAME}", client.read("$server/whoami"))
                assertEquals("2.05 Content hello from aiocoap", client.read("$server/hello"))
            }
        }
        path.assertImpaired()
    }

    // ---------------------------------------------------------------- kcoap as server

    @Test
    fun aiocoapClientAgainstKcoap() = runBlocking<Unit> { aiocoapAgainstServer(seed = 6, isProtected = false) }

    @Test
    fun aiocoapClientAgainstKcoapUnderOscore() = runBlocking<Unit> {
        aiocoapAgainstServer(seed = 7, isProtected = true)
    }

    @Test
    fun libcoapClientAgainstKcoap() = runBlocking<Unit> { libcoapAgainstServer(seed = 8, isProtected = false) }

    @Test
    fun libcoapClientAgainstKcoapUnderOscore() = runBlocking<Unit> {
        libcoapAgainstServer(seed = 9, isProtected = true)
    }

    /** aiocoap runs EDHOC for each of its requests, so this is four handshakes. */
    @Test
    fun rfc9668CombinedRequestAsServerAgainstAiocoap() = runBlocking<Unit> {
        val kcoap = PeerIdentity.create(crypto, "kcoap", byteArrayOf(0x0c))
        val aiocoap = PeerIdentity.create(crypto, "aiocoap", byteArrayOf(0x05))
        val (device, base) = startDevice(listOf(kcoap), listOf(aiocoap))
        val path = path(base.substringAfterLast(':').toInt(), seed = 10)
        val server = "coap://127.0.0.1:${path.port}"
        val steps = Array(4) { "GET lights" }
        val credentials = Aiocoap.clientCredentials(server, aiocoap, kcoap)
        val run = Aiocoap.client(conf, server, *steps, credentials = credentials, ackTimeout = ACK_TIMEOUT)
        assertEquals(List(4) { "2.05 [on]" }, run.results.map { "$it" }, run.log)
        // A duplicate neither ran a handshake nor a request again.
        assertEquals(4, device.established.size)
        assertEquals(4, device.lights.map { assertIs<EdhocIdentity>(it.identity).oscore }.distinct().size)
        path.assertImpaired(reorders = false)
    }

    // ---------------------------------------------------------------- the exchanges

    private suspend fun clientAgainstAiocoap(seed: Long, isProtected: Boolean) {
        val port = Container.freePort()
        val credentials = if (isProtected) oscore.aiocoapServer() else null
        closeAfterTest(Aiocoap.startServer(conf, port, credentials, isProtected, ACK_TIMEOUT), "impaired-aiocoap-$port")
        val path = path(port, seed)
        val server = "coap://127.0.0.1:${path.port}"
        val client = impairedClient(isProtected)
        withTimeout(LIMIT) {
            // Every POST ran once: a duplicate that ran again would leave a gap in what the others were told.
            val tallies = concurrently(12) { client.post("$server/tally", byteArrayOf()).payloadAsText().toInt() }
            assertEquals((1..12).toList(), tallies.sorted())
            exchangeEverything(client, server, "hello from aiocoap")
        }
        path.assertImpaired()
    }

    private suspend fun clientAgainstLibcoap(seed: Long, isProtected: Boolean) {
        val path = path(startLibcoap(isProtected).second, seed)
        val server = "coap://127.0.0.1:${path.port}"
        val client = impairedClient(isProtected, LIBCOAP_BLOCK)
        withTimeout(LIMIT) {
            // Alone, see upstreamLibcoapServerNeverAnswersARequestWithAnOlderEcho.
            insist { client.get("$server/") }
            val pages = concurrently(12) { insist { client.get("$server/") }.code }
            assertEquals(List(12) { CoapCode.CONTENT }, pages)
            insist {
                client.put("$server/example_data", UdpDevice.firmware)
                client.get("$server/example_data").payload.takeIf { it.contentEquals(UdpDevice.firmware) }
            }
            val times = insist { client.observe("$server/time").take(3).toList() }.map { it.payloadAsText() }
            assertEquals(3, times.distinct().size, "$times")
        }
        path.assertImpaired()
    }

    private suspend fun aiocoapAgainstServer(seed: Long, isProtected: Boolean) {
        val (kcoap, path) = startServer(seed, isProtected)
        val base = "coap://127.0.0.1:${path.port}"
        val credentials = if (isProtected) oscore.aiocoapClient(base) else null
        val posts = Array(6) { "POST tally x" }
        val run = Aiocoap.client(
            conf, base, *posts, "PUT store @3000", "GET big", "OBSERVE counter 4", "GET separate",
            credentials = credentials, ackTimeout = ACK_TIMEOUT, stepLimit = 60.seconds,
        )
        val results = run.results
        assertTrue(results.all { it.error == null }, "$run")
        assertEquals((1..6).map { "$it" }, results.take(6).map { it.text })
        assertContentEquals(PeerRun.BIG, kcoap.stored)
        assertContentEquals(PeerRun.BIG, results[7].payload)
        val counts = results[8].payloads.map { it.decodeToString().removePrefix("count ").toInt() }
        assertEquals(counts.distinct().sorted(), counts, "an older state after a newer one")
        assertEquals("late", results[9].text)
        path.assertImpaired()
    }

    private suspend fun libcoapAgainstServer(seed: Long, isProtected: Boolean) {
        val (kcoap, path) = startServer(seed, isProtected, LIBCOAP_BLOCK)
        val base = "coap://127.0.0.1:${path.port}"
        val run = libcoapClient(isProtected)

        val tallies = (1..4).map { run(arrayOf("-m", "post", "-e", "x", "$base/tally")).stdout.trim() }
        assertEquals((1..4).map { "$it" }, tallies)
        File(conf, "big.txt").writeBytes(PeerRun.BIG)
        insist {
            run(arrayOf("-b", "$LIBCOAP_BLOCK", "-m", "put", "-f", "/conf/big.txt", "$base/store"))
            kcoap.stored.takeIf { it.contentEquals(PeerRun.BIG) }
        }
        insist {
            val body = run(arrayOf("-b", "$LIBCOAP_BLOCK", "$base/big")).stdout.trim()
            body.takeIf { it == PeerRun.BIG.decodeToString() }
        }

        // coap-client prints what arrives, older states and duplicates too. The Observe values tell the order (RFC 7641
        // §3.4); under OSCORE the log has the inner one, which is empty. It observes for the 4 s of -s, but ends after
        // those of -B only, of which the last one counts.
        val notification = Regex("Observe:(\\d*)[^\\]]*\\] :: 'count (\\d+)'")
        val seen = insist {
            val log = run(arrayOf("-v", "7", "-B", "10", "-s", "4", "$base/counter")).output
            val states = notification.findAll(log).map { it.groupValues }
            val pairs = states.map { (_, order, count) -> (order.toIntOrNull() ?: 0) to count.toInt() }.toSet()
            pairs.takeIf { it.size > 2 }
        }
        if (!isProtected) {
            val inOrder = seen.sortedBy { it.first }.map { it.second }
            assertEquals(inOrder.sorted(), inOrder, "$seen")
        }
        path.assertImpaired(reorders = false)
    }

    // ---------------------------------------------------------------- libcoap and a message that comes twice

    /**
     * Pins libcoap v4.3.5b: its server runs a Confirmable request again when a second copy arrives. By RFC 7252 §4.5 it
     * SHOULD process it once and repeat its answer, unless the request is idempotent. The last block of an upload is
     * not: libcoap takes the copy for a body of its own, which replaces the one it just stored. When libcoap knows its
     * duplicates, this test fails: then [clientAgainstLibcoap] needs no second attempt without OSCORE.
     */
    @Test
    fun upstreamLibcoapServerRunsADuplicatedRequestAgain() = runBlocking<Unit> {
        val (libcoap, port) = startLibcoap(isProtected = false)
        val path = path(port) { toServer, _ -> if (toServer) listOf(0, 100) else listOf(0) }
        val client = impairedClient(isProtected = false)
        withTimeout(LIMIT) {
            client.put("coap://127.0.0.1:${path.port}/example_data", "once".encodeToByteArray())
            delay(500.milliseconds)
            assertEquals(2, libcoap.logs().lines().count { "call custom handler for resource 'example_data'" in it })
        }
    }

    /**
     * Pins libcoap v4.3.5b: under OSCORE the second copy of a request is a replay for its server, which answers 4.01
     * "Replay detected" without protection, where RFC 7252 §4.5 has the answer repeated. So a request whose answer got
     * lost fails, although it was served. When libcoap repeats the answer, this test fails: then the tests under OSCORE
     * need no second attempt.
     */
    @Test
    fun upstreamLibcoapServerTakesARetransmissionUnderOscoreForAReplay() = runBlocking<Unit> {
        val lose = AtomicInteger()
        val path = path(startLibcoap(isProtected = true).second) { toServer, _ ->
            if (!toServer && lose.getAndUpdate { maxOf(it - 1, 0) } > 0) emptyList() else listOf(0)
        }
        val client = impairedClient(isProtected = true)
        val uri = "coap://127.0.0.1:${path.port}/"
        withTimeout(LIMIT) {
            assertEquals(CoapCode.CONTENT, client.get(uri).code)
            delay(300.milliseconds)
            // The Empty ACK and the separate response, or the piggybacked response and the first answer to the repeat.
            lose.set(2)
            val failure = assertFailsWith<CoapException> { client.get(uri) }
            assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
            assertEquals("Replay detected", failure.response?.payloadAsText())
            assertEquals(CoapCode.CONTENT, client.get(uri).code)
        }
    }

    /**
     * Pins libcoap v4.3.5b: after a start its server challenges each request with a new Echo value (RFC 8613 Appendix
     * B.1.2) and remembers the last one only. A request with an older value gets an Empty ACK and then nothing, though
     * the ACK stands for a response to come (RFC 7252 §5.2.2), and a new Echo value would let the client go on (RFC 9175
     * §2.3). So of several first requests at once only one is sure of an answer. When libcoap answers both, this test
     * fails: then [clientAgainstLibcoap] can start with all of them.
     */
    @Test
    fun upstreamLibcoapServerNeverAnswersARequestWithAnOlderEcho() = runBlocking<Unit> {
        // Both challenges are made before the first arrives, and the second takes longer.
        val path = path(startLibcoap(isProtected = true).second) { toServer, number ->
            listOf(if (toServer) 0 else listOf(200L, 800L).getOrElse(number) { 0 })
        }
        val client = impairedClient(isProtected = true)
        val answers = concurrently(2) { withTimeoutOrNull(6.seconds) { client.get("coap://127.0.0.1:${path.port}/") } }
        assertEquals(1, answers.count { it != null }, "$answers")
    }

    /**
     * Pins libcoap v4.3.5b: under OSCORE its client forgets a request with the first response, and `coap-client` ends
     * when a second copy of that response comes, in the middle of an upload and with status 0. By RFC 7252 §4.5 a copy
     * is processed once. When the upload completes, this test fails: then [libcoapAgainstServer] needs no second attempt.
     */
    @Test
    fun upstreamLibcoapClientEndsWhenAResponseUnderOscoreComesTwice() = runBlocking<Unit> {
        val kcoap = startServer(isProtected = true)
        val path = path(kcoap.port) { toServer, _ -> if (toServer) listOf(0) else listOf(0, 1) }
        File(conf, "big.txt").writeBytes(PeerRun.BIG)
        val upload = arrayOf("-v", "7", "-b", "$BLOCK", "-m", "put", "-f", "/conf/big.txt")
        val run = libcoapClient(isProtected = true)
        val output = run(upload + "coap://127.0.0.1:${path.port}/store")
        assertContains(output.output, "OSCORE: Security Context association not found")
        assertEquals(0, output.exitCode)
        assertEquals(0, kcoap.stored.size)
    }

    // ---------------------------------------------------------------- set-up

    private fun path(port: Int, seed: Long): ImpairedPath = ImpairedPath(port, seed).also { cleanUps += { it.close() } }

    private fun path(port: Int, fate: (toServer: Boolean, number: Int) -> List<Long>): ImpairedPath =
        ImpairedPath(port, fate).also { cleanUps += { it.close() } }

    private suspend fun impairedClient(isProtected: Boolean, blockSize: Int = BLOCK): CoapClient {
        val security: ClientMessageSecurity? = if (isProtected) oscore.kcoapClient() else null
        return newClient(security, blockSize, fast)
    }

    private suspend fun startServer(isProtected: Boolean, blockSize: Int = BLOCK): KcoapServer {
        val security: ServerMessageSecurity? = if (isProtected) oscore.kcoapServer() else null
        val server = KcoapServer.start(scope, security, blockSize, CoapEndpointConfig { parameters = fast })
        cleanUps += server::close
        return server
    }

    private suspend fun startServer(
        seed: Long,
        isProtected: Boolean,
        blockSize: Int = BLOCK,
    ): Pair<KcoapServer, ImpairedPath> {
        val server = startServer(isProtected, blockSize)
        return server to path(server.port, seed)
    }

    /** `coap-server` on 127.0.0.1 and its port, once it answers there. */
    private suspend fun startLibcoap(isProtected: Boolean): Pair<Container, Int> {
        val port = Container.freePort()
        val security = if (isProtected) oscore.libcoapServer().toTypedArray() else emptyArray()
        val command = arrayOf("coap-server", "-A", "127.0.0.1", "-p", "$port", "-d", "10", "-v", "7", *security)
        val libcoap = Container.start(LibcoapProxy.IMAGE, conf, *command)
        closeAfterTest(libcoap, "impaired-libcoap-$port")
        val probe = newClient(null, parameters = fast)
        withTimeout(30.seconds) {
            while (!runCatching { probe.ping("coap://127.0.0.1:$port") }.getOrDefault(false)) delay(100.milliseconds)
        }
        return libcoap to port
    }

    /** Runs `coap-client` with the arguments it gets. */
    private fun libcoapClient(isProtected: Boolean): (Array<String>) -> Container.Result {
        val security = if (isProtected) oscore.libcoapClient().toTypedArray() else emptyArray()
        return { Container.run(LibcoapProxy.IMAGE, conf, "coap-client", "-B", "60", *security, *it) }
    }

    /**
     * What [action] returns, once that is not null: libcoap spoils or refuses an exchange of which a message came twice, as
     * the `upstreamLibcoap…` tests show, and the next attempt has other luck.
     */
    private suspend fun <T : Any> insist(action: suspend () -> T?): T {
        repeat(ATTEMPTS) {
            try {
                action()?.let { return it }
            } catch (e: CoapException) {
                if (e.reason != CoapException.Reason.UNVERIFIED_RESPONSE) throw e
            }
        }
        fail("not once in $ATTEMPTS attempts")
    }

    private suspend fun <T> concurrently(times: Int, action: suspend () -> T): List<T> =
        coroutineScope { List(times) { async { action() } }.awaitAll() }

    /**
     * Fails when the path did nothing to the exchanges, since then the test showed nothing. A client that sends one
     * request after the other leaves little to overtake: then [reorders] is false, and it may not happen.
     */
    private fun ImpairedPath.assertImpaired(reorders: Boolean = true) {
        val counts = counts
        println("impaired path: $counts")
        assertTrue(counts.lost > 0 && counts.duplicated > 0 && (counts.overtaken > 0 || !reorders), "$counts")
    }

    private companion object {
        val ACK_TIMEOUT = 400.milliseconds
        val LIMIT = 120.seconds

        /** Small blocks, so that a body of 3000 bytes takes twelve exchanges. */
        const val BLOCK = 256

        /** Larger ones with libcoap, which has to get through a body without a fault at one attempt of [ATTEMPTS]. */
        const val LIBCOAP_BLOCK = 1024
        const val ATTEMPTS = 20
    }
}
