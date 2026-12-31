package dev.kcoap.coap.server

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.OptionSet
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What a proxy does with each option (RFC 7252 §5.4.2, §5.7.1): passed on, used up, or refused. */
class ProxiedOptionsTest {
    private val target = CoapUri.parse("coap://device.example.org:7000/a?b")
    private val destination = Endpoint.Udp("10.20.0.7", 7000)

    private fun option(number: Int, vararg value: Byte) = CoapOption(number, value)

    private fun passedOn(
        options: OptionSet,
        observe: Long? = null,
        isOwnEcho: (ByteArray) -> Boolean = { false },
    ): OptionSet {
        val request = CoapMessage.request(CoapCode.FETCH) {
            replaceOptions(options)
            payload = byteArrayOf(1, 2)
        }
        val passed = ProxiedOptions.request(request, target, destination, hopLimit = 9, observe, isOwnEcho)
        assertEquals(CoapCode.FETCH, passed.code)
        assertContentEquals(byteArrayOf(1, 2), passed.payload)
        return passed.options
    }

    /** Known or not, critical or not: the number alone says that these may go on. 9 is OSCORE and 21 EDHOC. */
    @Test
    fun rfc7252Section5_7_1SafeOptionsGoOnAsTheyAre() {
        val safe = listOf(
            option(1, 1, 2), option(4, 7), option(5), option(9, 9, 0, 1), option(12, 50), option(17, 60), option(21),
            option(252, 1), option(2049, 5), option(2052, 6), option(65_001, 7),
        )
        assertTrue(ProxiedOptions.refusedIn(OptionSet.of(safe)).isEmpty())
        val passed = passedOn(OptionSet.of(safe))
        for (option in safe) assertEquals(listOf(option), passed.filter { it.number == option.number })
        val answered = assertNotNull(ProxiedOptions.response(CoapResponse(CoapCode.CONTENT, OptionSet.of(safe))))
        assertEquals(safe, answered.options.toList())
    }

    @Test
    fun rfc7252Section5_7_1UnsafeOptionsThatNobodyKnowsAreRefused() {
        for (number in listOf(2050, 2051, 65_002, 65_003, 19, 31)) {
            val options = OptionSet.of(listOf(option(number, 1)))
            assertEquals(listOf(number), ProxiedOptions.refusedIn(options), "$number")
            assertNull(ProxiedOptions.response(CoapResponse(CoapCode.CONTENT, options)), "$number")
            assertFalse(ProxiedOptions.isRecognizedInResponse(number))
        }
    }

    /** RFC 7252 §5.4.3 and §5.4.5: one with a length it does not have, or once too often, is as good as unknown. */
    @Test
    fun malformedAndRepeatedUnsafeOptionsAreRefused() {
        val observeTooLong = option(CoapOptions.OBSERVE.number, 1, 2, 3, 4)
        assertEquals(listOf(6), ProxiedOptions.refusedIn(OptionSet.of(listOf(observeTooLong))))
        assertNull(ProxiedOptions.response(CoapResponse(CoapCode.CONTENT, OptionSet.of(listOf(observeTooLong)))))
        val twice = listOf(option(CoapOptions.MAX_AGE.number, 1), option(CoapOptions.MAX_AGE.number, 2))
        assertEquals(listOf(14), ProxiedOptions.refusedIn(OptionSet.of(twice)))
        assertNull(ProxiedOptions.response(CoapResponse(CoapCode.CONTENT, OptionSet.of(twice))))

        val twoSchemes = OptionSet.of(listOf(option(39, 'a'.code.toByte()), option(39, 'b'.code.toByte())))
        assertFalse(ProxiedOptions.hasReadableTarget(twoSchemes))
        assertFalse(ProxiedOptions.hasReadableTarget(OptionSet.of(listOf(option(35, -1, -2)))), "no UTF-8")
        assertFalse(ProxiedOptions.hasReadableTarget(OptionSet.of(listOf(option(7, 1, 2, 3)))), "a port of three bytes")
        assertTrue(ProxiedOptions.hasReadableTarget(OptionSet.build { proxyScheme("coap").uriPath("a").uriPath("b") }))
    }

    /** What the proxy uses up itself does not go on; the options of the target are written anew. */
    @Test
    fun theOptionsOfTheClientsSideEndHere() {
        val options = OptionSet.build {
            proxyUri("coap://somewhere/else")
            proxyScheme("coap")
            uriHost("x")
            uriPort(1)
            uriPath("y")
            uriQuery("z")
            observe(0)
            block1(BlockOption(3, false, 6))
            block2(BlockOption(0, false, 6))
            size1(4000)
            size2(0)
            hopLimit(200)
            noResponse(2)
            add(option(CoapOptions.REQUEST_TAG.number, 1))
        }
        val expected = OptionSet.build {
            uriHost("device.example.org")
            uriPath("a")
            uriQuery("b")
            hopLimit(9)
        }
        assertEquals(expected, passedOn(options))
        assertEquals(0L, passedOn(options, observe = 0).observe)
    }

    @Test
    fun noResponseGoesOnWhenNothingIsWanted() {
        assertEquals(26, passedOn(OptionSet.build { noResponse(26) }).noResponse)
        assertNull(passedOn(OptionSet.build { noResponse(10) }).noResponse)
        assertNull(passedOn(OptionSet.build { noResponse(0) }).noResponse)
    }

    /** RFC 9175 §2.3: a proxy "MUST" remove the Echo option it recognizes as its own. */
    @Test
    fun rfc9175Section2_3OnlyTheProxysOwnEchoEndsHere() {
        val options = OptionSet.build { echo(byteArrayOf(7)) }
        assertNull(passedOn(options, isOwnEcho = { true }).echo)
        assertContentEquals(byteArrayOf(7), passedOn(options) { false }.echo)
    }

    @Test
    fun theOptionsOfTheServersSideEndHere() {
        val options = OptionSet.build {
            contentFormat(ContentFormat.TEXT_PLAIN)
            etag(byteArrayOf(1))
            maxAge(7)
            observe(12)
            block2(BlockOption(0, false, 6))
            size2(10)
            size1(99)
        }
        val passed = assertNotNull(ProxiedOptions.response(CoapResponse(CoapCode.CONTENT, options))).options
        assertEquals(listOf(4, 12, 14), passed.map { it.number })
        // RFC 7959 §2.9.3: in a 4.13 it says how large a request may be.
        val tooLarge =
            assertNotNull(ProxiedOptions.response(CoapResponse(CoapCode.REQUEST_ENTITY_TOO_LARGE, options))).options
        assertEquals(99L, tooLarge.size1)
    }

    /** RFC 7959 §2.9.1: a 2.31 answers one block, so a request that is answered with it has no response. */
    @Test
    fun a2_31IsNoAnswer() {
        assertNull(ProxiedOptions.response(CoapResponse(CoapCode.CONTINUE)))
    }
}
