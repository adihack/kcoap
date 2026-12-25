package dev.kcoap.log

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Instant

class SinkTest {
    private fun record(message: String, level: LogLevel = LogLevel.INFO, error: Throwable? = null) =
        LogRecord(Instant.fromEpochMilliseconds(1_000), level, "test", message, error = error)

    @Test
    fun ringBufferKeepsTheNewestInOrder() {
        val sink = RingBufferSink(capacity = 3)
        (1..5).forEach { sink.write(record("m$it")) }
        assertEquals(listOf("m3", "m4", "m5"), sink.snapshot().map { it.message })
        assertEquals(2, sink.dropped)
        assertEquals(
            listOf(
                "1970-01-01T00:00:01Z I test: m3",
                "1970-01-01T00:00:01Z I test: m4",
                "1970-01-01T00:00:01Z I test: m5",
            ),
            sink.dump().lines(),
        )
        sink.clear()
        assertTrue(sink.snapshot().isEmpty())
        assertEquals(0, sink.dropped)
    }

    @Test
    fun ringBufferNeedsCapacity() {
        assertFailsWith<IllegalArgumentException> { RingBufferSink(0) }
    }

    @Test
    fun compositeAndFilter() {
        val all = RingBufferSink(10)
        val warnings = RingBufferSink(10)
        val sink = all + warnings.atLeast(LogLevel.WARN) + LogSink.None
        sink.write(record("info"))
        sink.write(record("warn", LogLevel.WARN))
        assertEquals(listOf("info", "warn"), all.snapshot().map { it.message })
        assertEquals(listOf("warn"), warnings.snapshot().map { it.message })
    }

    /** Fails every record, as a file sink on a full disk does. */
    private class FailingSink(private val error: Exception) : LogSink {
        var calls = 0

        override fun write(record: LogRecord) {
            calls++
            throw error
        }
    }

    @Test
    fun aSinkThatThrowsKeepsNoRecordFromTheOthers() {
        val before = RingBufferSink(10)
        val after = RingBufferSink(10)
        val failing = FailingSink(IllegalStateException("disk full"))
        val sink = before + failing + after

        sink.write(record("m1"))
        sink.write(record("m2", LogLevel.WARN))

        assertEquals(2, failing.calls, "a sink that failed is still asked: it may recover")
        for (other in listOf(before, after)) {
            assertEquals(listOf("m1", "m2"), other.snapshot().map { it.message }.filter { it.startsWith("m") })
        }
    }

    @Test
    fun theFirstFailureOfASinkIsReportedOnceToTheOthers() {
        val before = RingBufferSink(10)
        val after = RingBufferSink(10)
        val error = IllegalStateException("disk full")
        val sink = before + FailingSink(error) + after

        repeat(3) { sink.write(record("m$it")) }

        for (other in listOf(before, after)) {
            // Behind the record it failed on, so every sink keeps the order of the records.
            val seen = other.snapshot().map { if (it.error == null) it.message else "report" }
            assertEquals(listOf("m0", "report", "m1", "m2"), seen)
            val report = other.snapshot().single { it.error != null }
            assertEquals(LogLevel.ERROR, report.level)
            assertEquals(LogTags.LOG, report.tag)
            assertSame(error, report.error)
            assertTrue("FailingSink" in report.message, report.message)
        }
    }

    @Test
    fun everyFailingSinkIsReportedAndNoneIsToldForEver() {
        val healthy = RingBufferSink(10)
        val first = FailingSink(IllegalStateException("first"))
        val second = FailingSink(IllegalStateException("second"))
        val sink = first + healthy + second

        // Each report fails in the other failing sink, which must neither escape nor be reported in turn.
        repeat(2) { sink.write(record("m$it")) }

        assertEquals(listOf("m0", "first", "second", "m1"), healthy.snapshot().map { it.error?.message ?: it.message })
        assertEquals(3, first.calls)
        assertEquals(3, second.calls)
    }

    @Test
    fun aSinkWithoutANameIsReportedToo() {
        val healthy = RingBufferSink(10)
        val sink = LogSink { throw IllegalStateException("unnamed") } + healthy
        sink.write(record("m"))
        assertEquals(listOf(null, "unnamed"), healthy.snapshot().map { it.error?.message })
    }

    /** A sink does not suspend, so a cancellation from it is of work of its own, such as a cancelled future's. */
    @Test
    fun aCancellationOfTheSinksOwnIsAFailureOfThatSink() {
        val healthy = RingBufferSink(10)
        val sink = FailingSink(CancellationException("the upload was cancelled")) + healthy
        sink.write(record("m"))
        assertEquals(listOf("m", null), healthy.snapshot().map { it.message.takeIf { text -> text == "m" } })
    }

    @Test
    fun formatterShowsTheError() {
        // The exception's class name differs per platform, so only the stable parts are checked.
        val text = record("failed", LogLevel.ERROR, IllegalStateException("bad state")).toString()
        assertTrue(text.startsWith("1970-01-01T00:00:01Z E test: failed | error: "))
        assertTrue(text.endsWith("bad state"))
    }

    @Test
    fun consoleSinkPrints() {
        ConsoleSink().write(record("to stdout", error = RuntimeException("with trace")))
    }

    @Test
    fun offIsNotARecordLevel() {
        assertFailsWith<IllegalArgumentException> { record("x", LogLevel.OFF) }
    }
}
