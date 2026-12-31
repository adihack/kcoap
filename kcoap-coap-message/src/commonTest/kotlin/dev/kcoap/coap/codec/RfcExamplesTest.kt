package dev.kcoap.coap.codec

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.vectors.Framing
import dev.kcoap.coap.vectors.MESSAGE_EXAMPLES
import dev.kcoap.coap.vectors.MessageExample
import dev.kcoap.coap.vectors.URI_EXAMPLES
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.transport.CoapScheme
import kotlin.test.Test
import kotlin.test.assertEquals

/** The messages and URIs that RFC 7252, 7641, 7959 and 8323 give as examples; `tools/gen_coap_vectors.py` reads them out. */
class RfcExamplesTest {
    private fun codec(framing: Framing): MessageCodec = when (framing) {
        Framing.UDP -> UdpMessageCodec
        Framing.TCP -> ReliableMessageCodec.Tcp
        Framing.WEB_SOCKET -> ReliableMessageCodec.WebSocket
    }

    private fun OptionSet.asHex(): List<Pair<Int, String>> = map { it.number to it.value.toHex() }

    private fun optionsOf(values: List<Pair<Int, String>>): OptionSet =
        OptionSet.build { values.forEach { (number, value) -> add(CoapOption(number, value.hexToBytes())) } }

    private fun messageOf(example: MessageExample): CoapMessage = CoapMessage.build {
        example.type?.let { type = it }
        example.messageId?.let { messageId = it }
        code = example.code
        token = example.token.hexToBytes()
        options { example.options.forEach { (number, value) -> add(CoapOption(number, value.hexToBytes())) } }
        payload = example.payload.hexToBytes()
    }

    @Test
    fun everyExampleMessageIsWrittenAsItsRfcSays() {
        for (example in MESSAGE_EXAMPLES) {
            assertEquals(example.encoded, codec(example.framing).encode(messageOf(example)).toHex(), example.name)
        }
    }

    @Test
    fun everyExampleMessageIsReadAsItsRfcSays() {
        for (example in MESSAGE_EXAMPLES) {
            val message = codec(example.framing).decode(example.encoded.hexToBytes())
            if (example.framing == Framing.UDP) {
                assertEquals(example.type, message.type, example.name)
                assertEquals(example.messageId, message.messageId, example.name)
            }
            assertEquals(example.code, message.code, example.name)
            assertEquals(example.token, message.tokenHex, example.name)
            assertEquals(example.options, message.options.asHex(), example.name)
            assertEquals(example.payload, message.payload.toHex(), example.name)
        }
    }

    /**
     * §6.4 turns the URI into the options, and §6.5 the options into the URI. The last example escapes a "/" in the
     * query, which step 8 of §6.5 leaves as it is, so the URIs are compared after both were read.
     */
    @Test
    fun rfc7252AppendixBUrisAndOptionsStandForEachOther() {
        for (example in URI_EXAMPLES) {
            val uri = CoapUri.parse(example.uri)
            assertEquals(example.options, uri.toOptions(example.host, example.port).asHex(), example.uri)
            val rebuilt = CoapUri.fromOptions(CoapScheme.COAP, example.host, example.port, optionsOf(example.options))
            assertEquals(uri, rebuilt)
            assertEquals(example.uri.replace("?%2F%2F", "?//"), rebuilt.toString())
        }
    }

    /**
     * RFC 7959 §3: "a Block2 Option value of 33 would be shown as 2:2/0/32) and a Block1 Option value of 59 would be
     * shown as 1:3/1/128."
     */
    @Test
    fun rfc7959Section3TheNotationOfItsExamples() {
        assertEquals(33, BlockOption(2, more = false, sizeExponent = 1).toUint())
        assertEquals("2/0/32", BlockOption(2, more = false, sizeExponent = 1).toString())
        assertEquals(59, BlockOption(3, more = true, sizeExponent = 3).toUint())
        assertEquals("3/1/128", BlockOption(3, more = true, sizeExponent = 3).toString())
    }
}
