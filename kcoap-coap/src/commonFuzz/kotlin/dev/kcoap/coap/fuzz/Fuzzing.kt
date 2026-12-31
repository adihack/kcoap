package dev.kcoap.coap.fuzz

import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * How long the fixed seeds of one target may take. They need seconds, but half a minute on CI's Mac, and more while it
 * compiles something else: `runTest`'s own minute was not enough there. A call that never ends still fails the test.
 */
val FUZZ_TIMEOUT: Duration = 3.minutes

/** An invariant that input from a peer broke. */
class FuzzViolation(message: String, cause: Throwable? = null) : AssertionError(message, cause)

/**
 * Runs [round] once for every seed of [seeds], and names the seed of the one that fails. A round takes all its choices
 * from its seed, so [target] fails again with that seed alone; `kcoap.fuzz` and `kcoap.fuzz.seed` are read by the
 * `LongFuzzTest` of each module (docs/testing.md, "Fuzzing a running client and server").
 */
suspend fun fuzz(target: String, seeds: Iterable<Long>, round: suspend (seed: Long) -> Unit) {
    for (seed in seeds) {
        try {
            round(seed)
        } catch (e: Throwable) {
            // Cancellation too: it is runTest's after its timeout, when a call never ended, or one that got out of kcoap.
            throw FuzzViolation(
                "Fuzzing $target failed with seed $seed; run it alone with " +
                    "jvmTest --tests '*LongFuzzTest.$target' -Pkcoap.fuzz=1 -Pkcoap.fuzz.seed=$seed\n${e.message}",
                e,
            )
        }
    }
}
