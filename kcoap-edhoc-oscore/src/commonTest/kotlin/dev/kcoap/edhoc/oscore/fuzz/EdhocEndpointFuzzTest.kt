package dev.kcoap.edhoc.oscore.fuzz

import dev.kcoap.coap.fuzz.FUZZ_TIMEOUT
import dev.kcoap.coap.fuzz.fuzz
import kotlin.test.Test
import kotlinx.coroutines.test.runTest

/**
 * A running server with the EDHOC resource and running clients that authenticate with it, under hostile input
 * (docs/testing.md, "Fuzzing a running client and server"). `LongFuzzTest` runs more seeds.
 */
class EdhocEndpointFuzzTest {
    @Test
    fun rfc9528AppendixA_2AServerUnderAttackStillRunsHandshakes() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("edhoc", 1L..ROUNDS) { edhocRound(it) }
    }

    private companion object {
        const val ROUNDS = 4L
    }
}
