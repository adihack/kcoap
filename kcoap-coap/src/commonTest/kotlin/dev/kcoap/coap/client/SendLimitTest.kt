package dev.kcoap.coap.client

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest

/** The time a request under message security has to go out, which stands still while the security layer does more. */
class SendLimitTest {
    private val TestScope.seconds: Long get() = currentTime / 1000

    @Test
    fun whatEndsInTimeIsNotInterrupted() = runTest {
        var isDone = false
        SendLimit(5.seconds).run {
            delay(4.seconds)
            isDone = true
        }
        assertTrue(isDone)
        assertEquals(4, seconds)
        assertEquals(4, testScheduler.apply { advanceUntilIdle() }.currentTime / 1000, "no timer is left")
    }

    @Test
    fun whatHangsIsCancelledAtTheLimit() = runTest {
        var isCancelled = false
        SendLimit(5.seconds).run {
            try {
                awaitCancellation()
            } finally {
                isCancelled = true
            }
        }
        assertTrue(isCancelled)
        assertEquals(5, seconds)
    }

    @Test
    fun afterAPauseTheWholeTimeIsLeft() = runTest {
        SendLimit(5.seconds).run {
            delay(4.seconds)
            assertEquals("answer", outsideSendLimit { delay(60.seconds).let { "answer" } })
            awaitCancellation()
        }
        assertEquals(4 + 60 + 5, seconds)
    }

    @Test
    fun aPauseThatFailsOrIsCancelledEndsToo() = runTest {
        SendLimit(5.seconds).run {
            assertFailsWith<IllegalStateException> {
                outsideSendLimit {
                    delay(10.seconds)
                    error("No answer")
                }
            }
            coroutineScope {
                val cancelled = launch { outsideSendLimit { awaitCancellation() } }
                delay(10.seconds)
                cancelled.cancelAndJoin()
            }
            awaitCancellation()
        }
        assertEquals(10 + 10 + 5, seconds)
    }

    @Test
    fun pausesWithinAndBesideEachOtherLastUntilTheLastOneEnds() = runTest {
        SendLimit(5.seconds).run {
            coroutineScope {
                launch { outsideSendLimit { delay(8.seconds) } }
                launch {
                    outsideSendLimit {
                        outsideSendLimit { delay(1.seconds) }
                        delay(19.seconds)
                    }
                }
            }
            awaitCancellation()
        }
        assertEquals(20 + 5, seconds)
    }

    @Test
    fun failuresAndCancellationsOfOthersPass() = runTest {
        val failure = assertFailsWith<IllegalStateException> { SendLimit(5.seconds).run { error("broken") } }
        assertEquals("broken", failure.message)
        val foreign = assertFailsWith<CancellationException> {
            SendLimit(5.seconds).run { throw CancellationException("a store's own") }
        }
        assertEquals("a store's own", foreign.message)

        var isPastRun = false
        val caller = launch {
            SendLimit(5.seconds).run { awaitCancellation() }
            isPastRun = true
        }
        delay(1.seconds)
        caller.cancelAndJoin()
        assertFalse(isPastRun, "a cancelled caller does not go on")
        assertEquals(1, seconds)
    }

    @Test
    fun outsideOfARequestThereIsNothingToPause() = runTest {
        assertEquals("plain", outsideSendLimit { "plain" })
    }
}
