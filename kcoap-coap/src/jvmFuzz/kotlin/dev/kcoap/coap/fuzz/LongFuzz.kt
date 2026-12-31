package dev.kcoap.coap.fuzz

import java.io.File
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * Runs [round] for as many seeds as the system property `kcoap.fuzz` says, from `kcoap.fuzz.seed` on, or from the
 * clock, so that each run tries others; the test is skipped without. A single round writes all it logs to
 * `build/fuzz/<target>-<seed>.log`.
 */
fun longFuzz(target: String, round: suspend TestScope.(Long) -> Unit) {
    val rounds = System.getProperty("kcoap.fuzz")?.toLong()
    assumeTrue(rounds != null, "-Pkcoap.fuzz=<rounds> runs it")
    val first = System.getProperty("kcoap.fuzz.seed")?.toLong() ?: System.currentTimeMillis()
    val started = System.nanoTime()
    val trace = if (rounds == 1L) File("build/fuzz").apply { mkdirs() }.resolve("$target-$first.log").printWriter() else null
    FuzzWorld.trace = trace?.let { { line -> it.println(line) } }
    try {
        for (seed in first until first + rounds!!) runTest(timeout = 5.minutes) { fuzz(target, listOf(seed)) { round(it) } }
    } finally {
        FuzzWorld.trace = null
        trace?.close()
    }
    println("Fuzzing $target: $rounds rounds from seed $first in ${(System.nanoTime() - started) / 1_000_000} ms")
}
