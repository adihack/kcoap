package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.StreamedResponse
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestBodyStream
import dev.kcoap.testkit.LinkConditions
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/** A body that is collected again goes on where it stopped, also when the collection before was cut off at a bad moment. */
class StreamedCollectionTest {
    private val body = Random(4).nextBytes(1500)
    private val version = byteArrayOf(7)

    /** Collects this flow in turns of [turn] milliseconds, until its end. */
    private suspend fun Flow<ByteArray>.collectInTurns(turn: Int): ByteArray {
        var all = ByteArray(0)
        while (true) {
            withTimeoutOrNull(turn.milliseconds) { collect { all += it } } ?: continue
            return all
        }
    }

    private suspend fun TestScope.fixture(
        usesQBlock: Boolean,
    ): Triple<StackFixture, CoapServerConfig, CoapClientConfig> {
        val fixture = StackFixture(this)
        fixture.network.conditions = LinkConditions(latency = 5.milliseconds)
        val onServer = CoapServerConfig(
            amplification = AmplificationPolicy.OFF,
            qBlock = QBlockServerConfig(isEnabled = usesQBlock),
        )
        val onClient = CoapClientConfig {
            preferredBlockSize = 64
            qBlock = QBlockClientConfig(if (usesQBlock) QBlockMode.ASSUME_SUPPORTED else QBlockMode.OFF)
        }
        return Triple(fixture, onServer, onClient)
    }

    @Test
    fun aDownloadCollectedInTurnsLosesNothing() = runTest(timeout = 2.minutes) {
        for (usesQBlock in listOf(false, true)) {
            for (turn in 11..40) {
                val (fixture, onServer, onClient) = fixture(usesQBlock)
                val server = fixture.server(onServer) {
                    resource("firmware") { get { CoapResponse.content(body.asBodySource(), version) } }
                }
                val uri = fixture.uri(server, "/firmware")
                val got = fixture.client(onClient).download(uri, { nonConfirmable() }) { it.body.collectInTurns(turn) }
                assertContentEquals(body, got, "Q-Block: $usesQBlock, turns of $turn ms")
            }
        }
    }

    /** The piece is on its way to a collector that is cancelled before it runs again. */
    @Test
    fun aPieceThatComesAsTheHandlerStopsWaitingIsNotLost() = runTest {
        val stream = RequestBodyStream()
        val got = mutableListOf<Int>()
        var collecting: Job? = null
        val handler = launch {
            stream.run { body ->
                coroutineScope {
                    collecting = launch { body.collect { got += it[0].toInt() } }
                }
                body.collect { got += it[0].toInt() }
                CoapResponse.changed()
            }
        }
        runCurrent()
        val first = stream.offer(byteArrayOf(1))
        collecting?.cancel()
        runCurrent()
        assertEquals(listOf(1), got)
        assertTrue(first.isTaken.isCompleted, "the handler came back for more")
        stream.offer(byteArrayOf(2))
        stream.end()
        runCurrent()
        assertEquals(listOf(1, 2), got)
        assertTrue(handler.isCompleted)
    }

    @Test
    fun aPieceThatComesAsTheApplicationStopsWaitingIsNotLost() = runTest {
        var next = 1
        val response = StreamedResponse(CoapCode.CONTENT, OptionSet.EMPTY, size = 3, maxHeldSize = 100) { give ->
            if (next <= 3) give(byteArrayOf(next++.toByte()))
            // Such as giving back the place of the request, or leaving the context that it ran in.
            delay(1.seconds)
        }
        val got = mutableListOf<Int>()
        repeat(3) {
            val collecting = launch { response.body.collect { got += it[0].toInt() } }
            runCurrent()
            collecting.cancelAndJoin()
        }
        assertEquals(listOf(1, 2), got, "each turn gets what the one before left behind")
        response.body.collect { got += it[0].toInt() }
        assertEquals(listOf(1, 2, 3), got)
    }

    @Test
    fun anUploadCollectedInTurnsLosesNothing() = runTest(timeout = 2.minutes) {
        for (usesQBlock in listOf(false, true)) {
            for (turn in 1..30) {
                val (fixture, onServer, onClient) = fixture(usesQBlock)
                var got = ByteArray(0)
                val server = fixture.server(onServer) {
                    resource("upload") {
                        putStreamed(maxSize = 10_000) { body ->
                            got = body.collectInTurns(turn)
                            CoapResponse.changed()
                        }
                    }
                }
                val uri = fixture.uri(server, "/upload")
                val answer = fixture.client(onClient).put(uri, body.asBodySource()) { nonConfirmable() }
                assertEquals(CoapCode.CHANGED, answer.code)
                assertContentEquals(body, got, "Q-Block: $usesQBlock, turns of $turn ms")
            }
        }
    }
}
