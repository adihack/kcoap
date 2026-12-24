package dev.kcoap.common

import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.RingBufferSink
import dev.kcoap.log.plus
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.js
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIsNot
import kotlin.test.assertTrue
import kotlin.time.Instant

/** The errors of JavaScript itself, which `catch (e: Exception)` misses, at the boundaries of this module. */
class NativeFailuresTest {
    private val thrown: List<() -> Unit> = listOf(::throwSyntaxError, ::throwDomException)

    @Test
    fun anErrorOfJavaScriptIsAFailure() {
        for (block in thrown) {
            val error = assertFailsWith<Throwable> { block() }
            assertIsNot<Exception>(error, "what this test is about")
            val exception = error.asException()
            assertEquals(error, exception.cause)
            assertTrue(exception.message!!.isNotBlank())
        }
    }

    /** As a sink on `localStorage` fails once that is full (QuotaExceededError). */
    @Test
    fun aSinkThatThrowsOneKeepsNoRecordFromTheOthers() {
        for (block in thrown) {
            val healthy = RingBufferSink(10)
            (LogSink { block() } + healthy).write(LogRecord(Instant.fromEpochMilliseconds(0), LogLevel.INFO, "test", "m"))
            assertEquals(listOf("m", "report"), healthy.snapshot().map { if (it.error == null) it.message else "report" })
        }
    }
}

@OptIn(ExperimentalWasmJsInterop::class)
private fun throwSyntaxError(): Unit = js("{ JSON.parse('{') }")

@OptIn(ExperimentalWasmJsInterop::class)
private fun throwDomException(): Unit = js("{ throw new DOMException('full', 'QuotaExceededError') }")
