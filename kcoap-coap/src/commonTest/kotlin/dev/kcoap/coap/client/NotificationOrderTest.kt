package dev.kcoap.coap.client

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The formula of RFC 7641 §3.4 at its bounds, which no server reaches by counting. */
class NotificationOrderTest {
    private val half = 1L shl 23
    private val full = 1L shl 24

    /** A value is newer than those 1 to 2^23 - 1 before it on the circle, and than no other. */
    @Test
    fun rfc7641Section3_4ANewerValueIsLessThanHalfTheCircleAhead() {
        val random = Random(0x7641)
        val starts = listOf(0L, 1L, half - 1, half, half + 1, full - 1) + List(50) { random.nextLong(full) }
        val steps = listOf(0L, 1L, half - 1, half, half + 1, full - 1) + List(50) { random.nextLong(full) }
        for (v1 in starts) {
            for (step in steps) {
                assertEquals(step in 1..<half, NotificationOrder.isNewer(v1, (v1 + step) % full), "$step after $v1")
            }
        }
    }

    /** The third condition: more than 128 seconds after the freshest one, whatever the values say. */
    @Test
    fun rfc7641Section3_4After128SecondsAnyValueIsNewer() {
        val order = NotificationOrder()
        assertTrue(order.accept(100, 0.seconds))
        assertFalse(order.accept(99, 128.seconds), "exactly 128 s")
        assertTrue(order.accept(99, 128.seconds + 1.milliseconds))
        // Measured from the freshest one, not from the one that was dropped or from the first.
        assertTrue(order.accept(101, 200.seconds))
        assertFalse(order.accept(100, 300.seconds))
    }
}
