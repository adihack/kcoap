package dev.kcoap.common

import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.RingBufferSink
import dev.kcoap.log.plus
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.time.Instant

/** What a failure boundary makes of what it catches; NativeFailuresTest does it with errors of JavaScript itself. */
class FailuresTest {
    private class NoException : Throwable("neither an Exception nor an Error")

    @Test
    fun anExceptionStaysItself() {
        for (exception in listOf(IllegalStateException("x"), CancellationException("x"))) {
            assertSame<Throwable>(exception, exception.asException())
        }
    }

    @Test
    fun aThrowableThatIsNoExceptionBecomesTheCauseOfOne() {
        val thrown = NoException()
        val exception = thrown.asException()
        assertSame(thrown, exception.cause)
        assertEquals(thrown.toString(), exception.message)
    }

    @Test
    fun anErrorIsNotHandled() {
        val error = AssertionError("a test failed")
        assertSame(error, assertFailsWith<AssertionError> { error.asException() })
    }

    @Test
    fun aSinkThatThrowsOneKeepsNoRecordFromTheOthers() {
        val thrown = NoException()
        val healthy = RingBufferSink(10)
        (LogSink { throw thrown } + healthy).write(LogRecord(Instant.fromEpochMilliseconds(0), LogLevel.INFO, "test", "m"))
        assertEquals("m", healthy.snapshot().first().message)
        assertSame(thrown, healthy.snapshot().last().error?.cause)
    }

    @Test
    fun anErrorOfASinkIsNotHandledEither() {
        val sink = LogSink { throw AssertionError("a test failed") } + LogSink.None
        assertFailsWith<AssertionError> { sink.write(LogRecord(Instant.fromEpochMilliseconds(0), LogLevel.INFO, "test", "m")) }
    }
}
