package dev.kcoap.coap.fuzz

import kotlin.test.Test
import kotlin.test.assertFails
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.runTest

/** A failure of the endpoint fuzzer is worth nothing without the seed that brings it back (docs/testing.md). */
class FuzzingTest {
    private fun failureOf(round: suspend (Long) -> Unit): String =
        assertFails { runTest(timeout = 200.milliseconds) { fuzz("some", listOf(42), round) } }.stackTraceToString()

    @Test
    fun aRoundThatFailsNamesItsSeed() {
        val rounds = mapOf<String, suspend (Long) -> Unit>(
            "an exception" to { error("lost") },
            "a CancellationException that nobody asked for" to { throw CancellationException("stray") },
            "a call that never ends" to { awaitCancellation() },
        )
        for ((what, round) in rounds) {
            val failure = failureOf(round)
            assertTrue("Fuzzing some failed with seed 42" in failure, "$what: $failure")
        }
    }
}
