package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.vectors.BLOCKWISE_EXAMPLES
import dev.kcoap.coap.vectors.BlockwiseExample
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

/**
 * The figures of RFC 7959 §3.1 to §3.3 on the wire: kcoap's client and server together, and kcoap's server with a client
 * that sends exactly the requests of the figure. Every last block has [REST] bytes.
 */
class BlockwiseExamplesTest {
    private val methods = mapOf("GET" to CoapCode.GET, "PUT" to CoapCode.PUT, "POST" to CoapCode.POST)

    private fun figure(number: Int): BlockwiseExample = BLOCKWISE_EXAMPLES.single { it.figure == number }

    /** [message] as the figures write it, such as `GET 2:1/0/128`. */
    private fun line(message: CoapMessage): String {
        val name = methods.entries.firstOrNull { it.value == message.code }?.key
            ?: "${message.code.codeClass}.${message.code.detail.toString().padStart(2, '0')}"
        val blocks = listOfNotNull(message.options.block1?.let { "1:$it" }, message.options.block2?.let { "2:$it" })
        return (listOf(name) + blocks).joinToString(" ")
    }

    /** The block option of [kind] in [step], such as `2:1/0/128` for kind 2. */
    private fun block(step: String, kind: Int): BlockOption? {
        val option = step.substringAfter(" $kind:", "").substringBefore(' ').ifEmpty { return null }
        val (number, more, size) = option.split('/')
        return BlockOption(number.toLong(), more == "1", size.toInt().countTrailingZeroBits() - 4)
    }

    /** The size of the body that ends with the last block of [kind] in this figure. */
    private fun BlockwiseExample.bodySize(kind: Int): Int =
        steps.mapNotNull { block(it, kind) }.last().let { it.offset.toInt() + REST }

    private fun body(size: Int) = ByteArray(size) { (it / 16).toByte() }

    /** A server with the resources of the figures, whose responses have the size of [example]'s. */
    private suspend fun StackFixture.server(
        example: BlockwiseExample,
        blockSize: Int,
        uploads: MutableList<ByteArray>,
    ): CoapServer {
        val answer = body(if (example.steps.any { " 2:" in it }) example.bodySize(2) else 0)
        return server(CoapServerConfig(maxBlockSize = blockSize), maxDatagramSize = SMALL) {
            resource("status") { get { CoapResponse.content(answer) } }
            for (path in listOf("options", "soap")) {
                resource(path) {
                    put {
                        uploads += payload
                        CoapResponse.changed()
                    }
                    post {
                        uploads += payload
                        CoapResponse(CoapCode.CHANGED, payload = answer)
                    }
                }
            }
        }
    }

    private suspend fun StackFixture.smallClient(preferred: Int? = null): CoapClient =
        client(CoapClientConfig { preferredBlockSize = preferred }, maxDatagramSize = SMALL)

    /** [wire] is what [example] shows, with any messages where it leaves some out. */
    private fun assertShows(example: BlockwiseExample, wire: List<String>) {
        val gap = example.steps.indexOf("...")
        if (gap < 0) return assertEquals(example.steps, wire, example.title)
        val end = example.steps.drop(gap + 1)
        assertEquals(example.steps.take(gap), wire.take(gap), example.title)
        assertEquals(end, wire.takeLast(end.size), example.title)
    }

    @Test
    fun rfc7959Section3ClientAndServerTalkAsInTheFigures() = runTest {
        // Figure 4 has a client that changes the size on its way and Figure 11 one that asks for two sizes; kcoap's does
        // neither. Figure 8 has a server that acts on every block.
        for ((number, serverSize) in listOf(2 to 128, 3 to 128, 7 to 128, 9 to 32, 10 to 128)) {
            val example = figure(number)
            val fixture = StackFixture(this)
            val uploads = mutableListOf<ByteArray>()
            val server = fixture.server(example, serverSize, uploads)
            val client = fixture.smallClient(preferred = if (number == 3) 64 else null)
            val method = methods.getValue(example.steps.first().substringBefore(' '))
            val sent = if (example.steps.any { " 1:" in it }) body(example.bodySize(1)) else ByteArray(0)
            val expected = if (example.steps.any { " 2:" in it }) body(example.bodySize(2)) else ByteArray(0)

            val request = CoapRequest.Builder(method, CoapUri.parse(fixture.uri(server, example.path)))
            val response = client.request(request.apply { payload = sent }.build())

            assertShows(example, fixture.traffic.mapNotNull { it.message }.map(::line))
            if (sent.isNotEmpty()) assertContentEquals(sent, uploads.single(), example.title)
            assertContentEquals(expected, response.payload, example.title)
        }
    }

    @Test
    fun rfc7959Section3TheServerAnswersTheRequestsOfTheFigures() = runTest {
        for (example in BLOCKWISE_EXAMPLES.filter { it.figure != 8 }) {
            val fixture = StackFixture(this)
            val uploads = mutableListOf<ByteArray>()
            val server = fixture.server(example, if (example.figure == 9) 32 else 128, uploads)
            val client = RawClient.of(fixture, server)
            for ((request, answer) in (example.steps - "...").chunked(2)) {
                val part = block(request, 1)
                val payload = if (part == null) ByteArray(0) else ByteArray(if (part.more) part.size else REST)
                val response = client.ask(methods.getValue(request.substringBefore(' ')), example.path, payload) {
                    part?.let { block1(it) }
                    block(request, 2)?.let { block2(it) }
                }
                assertEquals(answer, line(response), "${example.title}: $request")
            }
            assertEquals(if (example.path == "/status") 0 else 1, uploads.size, example.title)
        }
    }

    /**
     * §3.2: "A stateless server that simply builds/updates the resource in place (statelessly) may indicate this by not
     * setting the more bit in the response".
     */
    @Test
    fun rfc7959Figure8TheClientGoesOnAfterABlockThatWasActedOn() = runTest {
        val example = figure(8)
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val answers = example.steps.filterIndexed { index, _ -> index % 2 == 1 }.iterator()
        fixture.scripted(transport) {
            CoapMessage.build {
                code = CoapCode.CHANGED
                options { block1(block(answers.next(), 1)!!) }
            }
        }
        val response = fixture.smallClient().put(transport.uri(example.path), body(example.bodySize(1)))
        assertEquals(CoapCode.CHANGED, response.code)
        assertShows(example, fixture.traffic.mapNotNull { it.message }.map(::line))
    }

    private companion object {
        const val REST = 10

        /** Messages of this size have room for blocks of 128 bytes, as in the figures, and not for 256 or a whole body. */
        const val SMALL = 200
    }
}
