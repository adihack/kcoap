package dev.kcoap.log

import dev.kcoap.common.asException
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * Where log records go. Implement it to forward records to your own logging (SLF4J, Logcat, OSLog,
 * crash reporting), or combine the sinks provided here.
 *
 * [write] is called on the thread that logs, so it must be quick and thread safe. It must not throw;
 * a failing sink should drop the record. One that throws all the same never harms the code that logs, nor, in a
 * [CompositeSink], the other sinks.
 */
public fun interface LogSink {
    public fun write(record: LogRecord)

    public companion object {
        /** Discards everything. */
        public val None: LogSink = LogSink { }
    }
}

/** Sends each record to this sink and to [other]. */
public operator fun LogSink.plus(other: LogSink): LogSink = CompositeSink(listOf(this, other))

/** Passes on only records at [level] or above, for example to send warnings to a crash reporter. */
public fun LogSink.atLeast(level: LogLevel): LogSink = LogSink { record ->
    if (record.level >= level) write(record)
}

/**
 * Fans each record out to several sinks, in order. A sink that throws, against the [LogSink] contract, keeps no
 * record from the others: it is asked again for the next one, and the others get one record at ERROR under
 * [LogTags.LOG] with its first exception, so that a full disk behind one sink still shows in another.
 */
@OptIn(ExperimentalAtomicApi::class)
public class CompositeSink(sinks: List<LogSink>) : LogSink {
    private val sinks: List<LogSink> = sinks.flatMap { if (it is CompositeSink) it.sinks else listOf(it) }
    private val outlets: List<Outlet> = this.sinks.map(::Outlet)

    /** One of the sinks, and whether the others were told that it fails. */
    private class Outlet(val sink: LogSink) {
        private val isReported = AtomicBoolean(false)

        /** The exception [sink] threw on [record], or null. */
        fun write(record: LogRecord): Exception? = try {
            sink.write(record)
            null
        } catch (e: Throwable) {
            // A CancellationException too: a sink does not suspend, so one that throws it reports work of its own,
            // such as a cancelled future, and never that the coroutine which logs was cancelled.
            e.asException()
        }

        /** Whether this is the first failure to tell the others about. */
        fun isFirstFailure(): Boolean = isReported.compareAndSet(expectedValue = false, newValue = true)
    }

    override fun write(record: LogRecord) {
        // The reports go after the record they are about, so every sink sees the records in one order.
        val reports = outlets.mapNotNull { outlet ->
            val error = outlet.write(record)
            if (error != null && outlet.isFirstFailure()) outlet to reportOf(outlet.sink, record, error) else null
        }
        for ((failed, report) in reports) {
            // One that fails on the report is reported when it fails on a record of its own.
            for (outlet in outlets) if (outlet !== failed) outlet.write(report)
        }
    }

    private fun reportOf(sink: LogSink, record: LogRecord, error: Exception): LogRecord {
        val name = sink::class.simpleName ?: "without a name"
        val message = "The log sink $name failed and misses records; this is reported once"
        return LogRecord(record.timestamp, LogLevel.ERROR, LogTags.LOG, message, error = error)
    }
}

/** Prints each record as one line on standard output: stdout on JVM and native, `console.log` on JS. */
public class ConsoleSink(
    private val formatter: LogFormatter = LogFormatter.Default,
) : LogSink {
    override fun write(record: LogRecord) {
        println(formatter.format(record))
        record.error?.let { println(it.stackTraceToString()) }
    }
}
