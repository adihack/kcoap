package dev.kcoap.oscore.fuzz

import dev.kcoap.coap.fuzz.FUZZ_TIMEOUT
import dev.kcoap.coap.fuzz.fuzz
import kotlin.test.Test
import kotlinx.coroutines.test.runTest

/**
 * A running server and running clients that speak OSCORE, under hostile input (docs/testing.md, "Fuzzing a running
 * client and server"): whatever happens to its messages, no client gets what its server did not send it for this
 * request, and no request has its effect twice (RFC 8613 §7.4, §8). `LongFuzzTest` runs more seeds.
 */
class OscoreEndpointFuzzTest {
    @Test
    fun rfc8613Section8NothingThatWasChangedOrReplayedIsAccepted() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("oscore", 1L..ROUNDS) { oscoreRound(it) }
    }

    @Test
    fun rfc8613AppendixB2LosingContextsRepeatsNoEffect() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("rederivation", 1L..ROUNDS) { rederivationRound(it) }
    }

    private companion object {
        const val ROUNDS = 6L
    }
}
