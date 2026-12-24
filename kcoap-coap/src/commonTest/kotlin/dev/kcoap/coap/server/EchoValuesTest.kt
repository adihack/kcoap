package dev.kcoap.coap.server

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

/** The Echo values of a resource that asks for fresh requests (RFC 9175 §2.3, Appendix A item 1). */
class EchoValuesTest {
    private val clock = TestTimeSource()
    private val within = 40.seconds

    /** Values that count up from 1, so a test sees which one it got. */
    private var drawn = 0
    private val values = EchoValues { length -> ByteArray(length).also { it[0] = (++drawn).toByte(); it[1] = (drawn shr 8).toByte() } }

    private fun current(within: Duration = this.within) = values.current(within, clock)

    @Test
    fun rfc9175AppendixAAValueIsFreshUntilItsWindowEnds() {
        val value = current()

        assertEquals(EchoValues.LENGTH, value.size)
        assertTrue(values.isFresh(value, within))
        clock += within - 1.nanoseconds
        assertTrue(values.isFresh(value, within))
        clock += 1.nanoseconds
        assertFalse(values.isFresh(value, within), "RFC 9175 §2.3: t1 - t0 < T")
    }

    @Test
    fun onlyAValueMadeHereIsFresh() {
        assertFalse(values.isFresh(ByteArray(EchoValues.LENGTH), within), "before there is any")
        val value = current()

        assertFalse(values.isFresh(null, within))
        assertFalse(values.isFresh(ByteArray(0), within))
        assertFalse(values.isFresh(value.copyOf(value.size - 1), within))
        assertFalse(values.isFresh(value + 0, within))
        value[8] = 1
        assertFalse(values.isFresh(value, within), "and the caller cannot change the one that is kept")
    }

    @Test
    fun aNewValueIsDrawnAfterAQuarterOfTheWindow() {
        val first = current()
        clock += 10.seconds - 1.nanoseconds
        assertContentEquals(first, current())
        clock += 1.nanoseconds

        val second = current()

        assertFalse(first.contentEquals(second))
        assertTrue(values.isFresh(first, within) && values.isFresh(second, within), "clients still return the first")
    }

    @Test
    fun atMostFourValuesAreKeptAndEachForThreeQuartersOfTheWindow() {
        val handedOut = mutableListOf<Pair<ByteArray, Duration>>()
        val start = clock.markNow()
        repeat(1000) {
            handedOut += current() to start.elapsedNow()
            assertTrue(values.size <= EchoValues.MAX_VALUES)
            val now = start.elapsedNow()
            for ((value, at) in handedOut.takeLast(8)) {
                if (now - at <= within * 3 / 4) assertTrue(values.isFresh(value, within), "handed out at $at, now $now")
            }
            clock += within / 10
        }
        assertEquals(1000 / 3 + 1, drawn, "a new one every 3 calls, 4 s apart")
    }

    @Test
    fun rfc9175AppendixAExpireRefusesEveryOlderValue() {
        for (window in listOf(within, Duration.INFINITE)) {
            val older = current(window)
            clock += 11.seconds
            val newer = current(window)
            assertTrue(values.isFresh(newer, window))

            values.expire()

            assertFalse(values.isFresh(older, window))
            assertFalse(values.isFresh(newer, window))
            assertEquals(0, values.size)
            assertTrue(values.isFresh(current(window), window), "what is made after the event is fresh")
            values.expire()
        }
    }

    @Test
    fun anEndlessWindowKeepsOneValue() {
        val value = current(Duration.INFINITE)
        clock += (365 * 24 * 3600).seconds

        assertContentEquals(value, current(Duration.INFINITE), "until an event ends it")
        assertTrue(values.isFresh(value, Duration.INFINITE))
        assertEquals(1, values.size)
    }

    @Test
    fun rfc9175Section5TheDefaultValuesAreRandom() {
        val others = List(50) { EchoValues().current(within, clock).toList() }

        assertEquals(50, others.toSet().size)
    }
}
