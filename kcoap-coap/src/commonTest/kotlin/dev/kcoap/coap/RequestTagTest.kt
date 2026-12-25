package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.testkit.LinkConditions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * Requests to one resource whose bodies are under way at the same time, or were, are told apart by Request-Tag
 * (RFC 9175 §3): each gets its own answer, and the server gets each body as it was sent.
 */
class RequestTagTest {
    private fun body(letter: Char, size: Int) = ByteArray(size) { letter.code.toByte() }

    /** Which letters [bytes] has, in blocks of [size]: `AAB` for two blocks of A and one of B. */
    private fun blocks(bytes: ByteArray, size: Int = 256): String =
        bytes.toList().chunked(size).joinToString("") { block ->
            block.distinct().joinToString("") { "${it.toInt().toChar()}" }
        }

    /** A resource that answers every method with [answerSize] copies of the first letter of the request's body. */
    private class Rpc(private val answerSize: Int, private val sameETag: Boolean = false) {
        val bodies = mutableListOf<ByteArray>()

        fun routes(): ResourceBuilder.() -> Unit = {
            resource("rpc") {
                get { answer('G') }
                post { answer() }
                put { answer() }
                delete { answer('D') }
                fetch { answer() }
                patch { answer() }
                ipatch { answer() }
            }
        }

        private fun RequestContext.answer(letter: Char = payload[0].toInt().toChar()): CoapResponse {
            bodies += payload
            val response = CoapResponse(CoapCode.CHANGED, payload = ByteArray(answerSize) { letter.code.toByte() })
            return if (sameETag) response.withOptions { etag(byteArrayOf(1)) } else response
        }
    }

    private fun tags(messages: List<CoapMessage>): Set<List<List<Byte>>> =
        messages.filter { it.isRequest }.map { request -> request.options.requestTags.map { it.toList() } }.toSet()

    /** Sends a request of [size] bytes for each letter of [letters] at once, and checks that each gets its own answer. */
    private suspend fun TestScope.eachGetsItsOwnAnswer(
        client: CoapClient,
        uri: String,
        method: CoapCode,
        answerSize: Int,
        size: Int = 5,
        letters: String = "ABCD",
        isConfirmable: Boolean = true,
    ) {
        val answers = letters.map { letter ->
            async {
                client.request(method, CoapUri.parse(uri)) {
                    payload = body(letter, size)
                    contentFormat(ContentFormat.OCTET_STREAM)
                    this.isConfirmable = isConfirmable
                }
            }
        }.awaitAll()
        for ((letter, answer) in letters.toList().zip(answers)) {
            assertContentEquals(body(letter, answerSize), answer.payload, "$method $letter")
        }
    }

    private suspend fun StackFixture.rpc(rpc: Rpc): CoapServer {
        network.conditions = LinkConditions(latency = 20.milliseconds, jitter = 5.milliseconds)
        return server(routes = rpc.routes())
    }

    @Test
    fun rfc9175Section3_5_2SmallRequestsAtOnceGetTheirOwnAnswersInBlocks() = runTest {
        for (method in listOf(CoapCode.POST, CoapCode.PUT, CoapCode.PATCH, CoapCode.IPATCH, CoapCode.FETCH)) {
            val fixture = StackFixture(this)
            val rpc = Rpc(answerSize = 3000)
            val server = fixture.rpc(rpc)
            val client = fixture.client()

            eachGetsItsOwnAnswer(client, fixture.uri(server, "/rpc"), method, answerSize = 3000)

            assertEquals(4, rpc.bodies.size, "$method: each ran once")
            assertEquals(
                setOf(emptyList(), listOf(listOf<Byte>(1)), listOf(listOf<Byte>(2)), listOf(listOf<Byte>(3))),
                tags(fixture.sentBy(client.endpoint)),
                "$method: the first goes without the option, the others have a short value each (RFC 9175 §3.4)",
            )
        }
    }

    @Test
    fun answersWithTheSameETagDoNotMix() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.rpc(Rpc(answerSize = 3000, sameETag = true))

        // RFC 9175 §3.8 forbids the server one ETag for two representations, and no client could tell them apart.
        eachGetsItsOwnAnswer(fixture.client(), fixture.uri(server, "/rpc"), CoapCode.POST, answerSize = 3000)
    }

    @Test
    fun protectedRequestsAtOnceGetTheirOwnAnswersInBlocks() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(security = ServerSide()), routes = Rpc(answerSize = 3000).routes())
        val client = fixture.client(CoapClientConfig { security = ClientSide() })

        eachGetsItsOwnAnswer(client, fixture.uri(server, "/rpc"), CoapCode.POST, answerSize = 3000)
    }

    @Test
    fun requestsAtOnceOverTcpGetTheirOwnAnswersInBlocks() = runTest {
        val fixture = ReliableFixture(this, chunkSize = 4096)
        fixture.server(routes = Rpc(answerSize = 300_000).routes())

        eachGetsItsOwnAnswer(fixture.client(), fixture.uri("/rpc"), CoapCode.POST, answerSize = 300_000)
    }

    @Test
    fun requestsAtOnceGetTheirOwnAnswersInQBlock2() = runTest {
        for (isConfirmable in listOf(true, false)) {
            val fixture = StackFixture(this)
            val config = CoapServerConfig(
                amplification = AmplificationPolicy.OFF,
                qBlock = QBlockServerConfig(isEnabled = true),
            )
            val server = fixture.server(config, routes = Rpc(answerSize = 3000).routes())
            fixture.network.conditions = LinkConditions(latency = 20.milliseconds)
            val client = fixture.client(
                CoapClientConfig {
                    preferredBlockSize = 64
                    qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED)
                },
                // With one slot, Non-confirmable bodies wait for each other (RFC 9177 §7.2).
                fixture.endpointConfig(parameters = TransmissionParameters(nstart = 4)),
            )

            // More blocks than MAX_PAYLOADS, so the client has to ask for the rest of each body (RFC 9177 §4.4).
            val uri = fixture.uri(server, "/rpc")
            eachGetsItsOwnAnswer(client, uri, CoapCode.POST, 3000, letters = "AB", isConfirmable = isConfirmable)
        }
    }

    @Test
    fun rfc9175Section3_4RequestsThatRunAloneCarryNoTag() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.rpc(Rpc(answerSize = 3000))
        val client = fixture.client()
        val uri = fixture.uri(server, "/rpc")

        for (size in listOf(5, 2000, 5)) client.post(uri, body('A', size))
        client.delete(uri)
        // Neither do GETs at once: they ask for the same representation.
        List(3) { async { client.get(uri) } }.awaitAll()

        assertEquals(setOf(emptyList()), tags(fixture.sentBy(client.endpoint)))
        assertEquals(0, client.endpoint.requestTags.untaggedCount())
    }

    @Test
    fun rfc7959Section2_9_3ARequestThatHasToGoInBlocksAfterAllKeepsItsTag() = runTest {
        val fixture = StackFixture(this)
        val refused = mutableSetOf<Byte>()
        val server = fixture.server {
            resource("picky") {
                post {
                    if (refused.add(payload[0])) {
                        CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE)
                            .withOptions { block1(BlockOption(0, true, 4)) }
                    } else {
                        CoapResponse(CoapCode.CHANGED, payload = ByteArray(3000) { payload[it % payload.size] })
                    }
                }
            }
        }
        val client = fixture.client()
        fixture.network.conditions = LinkConditions(latency = 20.milliseconds)

        eachGetsItsOwnAnswer(client, fixture.uri(server, "/picky"), CoapCode.POST, answerSize = 3000, size = 500)

        val operations = fixture.sentBy(client.endpoint).filter { it.isRequest }
            .groupBy({ request -> request.options.requestTags.map { it.toList() } }) { it.options }
        assertEquals(4, operations.size)
        for ((tag, requests) in operations) {
            assertEquals(listOf(null, 0L, 1L, null, null), requests.map { it.block1?.number }, "$tag: first whole")
            assertEquals(listOf(1L, 2L), requests.mapNotNull { it.block2?.number }, "$tag: the rest of the answer")
        }
    }

    @Test
    fun rfc9175Section3_5_2ClientsOfOneEndpointTellTheirRequestsApart() = runTest {
        val fixture = StackFixture(this)
        val rpc = Rpc(answerSize = 3000)
        val server = fixture.rpc(rpc)
        val endpoint = fixture.endpoint()
        val clients = List(2) { CoapClient(endpoint, CoapClientConfig { preferredBlockSize = 256 }) }

        val answers = clients.zip("AB".toList()).map { (client, letter) ->
            async { client.put(fixture.uri(server, "/rpc"), body(letter, 1000)) }
        }.awaitAll()

        assertEquals(listOf("AAAA", "BBBB"), rpc.bodies.map(::blocks).sorted())
        assertEquals(listOf(setOf('A'), setOf('B')), answers.map { it.payloadAsText().toSet() })
    }
}
