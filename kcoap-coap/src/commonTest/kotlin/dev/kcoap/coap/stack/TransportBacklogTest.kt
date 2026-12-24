package dev.kcoap.coap.stack

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** How long a keep-alive Ping is excused for what a transport took before it. */
class TransportBacklogTest {
    private val mebibyte = 1024 * 1024

    @Test
    fun whatWasWrittenDrainsAtOneMebibytePerStallTimeout() {
        val backlog = TransportBacklog(1.minutes)
        assertEquals(Duration.ZERO, backlog.remaining(5.seconds), "nothing was written")
        backlog.written(5.seconds, mebibyte)
        assertEquals(60.seconds, backlog.remaining(5.seconds))
        assertEquals(20.seconds, backlog.remaining(45.seconds))
        backlog.written(45.seconds, mebibyte / 2)
        assertEquals(50.seconds, backlog.remaining(45.seconds))
        assertEquals(Duration.ZERO, backlog.remaining(10.minutes), "and never less than nothing")
        backlog.written(10.minutes, mebibyte)
        assertEquals(60.seconds, backlog.remaining(10.minutes), "a quiet time is not saved up")
    }

    @Test
    fun aFewMessagesAreNoBacklog() {
        val backlog = TransportBacklog(1.minutes)
        repeat(10) { backlog.written(1.seconds, 1000) }
        assertEquals(Duration.ZERO, backlog.remaining(1.seconds))
    }

    @Test
    fun aTransportHoldsFourMebibytesAtMostUnlessItsMessagesAreLarger() {
        val backlog = TransportBacklog(1.minutes)
        repeat(100) { backlog.written(1.seconds, mebibyte) }
        assertEquals(4.minutes, backlog.remaining(1.seconds))
        backlog.written(1.seconds, mebibyte, inTransit = 32L * mebibyte)
        assertEquals(5.minutes, backlog.remaining(1.seconds))
        backlog.written(1.seconds, 1)
        assertEquals(4.minutes, backlog.remaining(1.seconds), "the large messages are through")
    }

    @Test
    fun theRateFollowsTheStallTimeout() {
        val patient = TransportBacklog(10.minutes)
        patient.written(Duration.ZERO, mebibyte)
        assertEquals(10.minutes, patient.remaining(Duration.ZERO))
        val withoutTimeout = TransportBacklog(null)
        withoutTimeout.written(Duration.ZERO, mebibyte)
        assertEquals(1.minutes, withoutTimeout.remaining(Duration.ZERO))
        val endless = TransportBacklog(Duration.INFINITE)
        endless.written(Duration.ZERO, mebibyte)
        assertEquals(1.minutes, endless.remaining(Duration.ZERO), "no limit for a write, as with null, is no excuse for a Ping")
    }
}
