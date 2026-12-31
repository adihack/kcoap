package dev.kcoap.coap.fuzz

import kotlin.test.Test
import kotlinx.coroutines.test.runTest

/**
 * A running server and running clients under hostile input (docs/testing.md, "Fuzzing a running client and server"),
 * with a few fixed seeds on every target. `LongFuzzTest` runs the same rounds for as long as it is told.
 */
class EndpointFuzzTest {
    @Test
    fun aServerUnderAttackServesTheNextClient() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("datagramServer", 1L..ROUNDS) { datagramServerRound(it) }
    }

    @Test
    fun clientsOnALossyNetworkGetTheirOwnAnswers() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("datagramLoss", 1L..ROUNDS) { datagramLossRound(it) }
    }

    @Test
    fun clientsAndServersSurviveChangedMessages() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("datagramChanges", 1L..ROUNDS) { datagramChangesRound(it) }
    }

    @Test
    fun clientsOnConnectionsGetTheirOwnAnswers() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("connections", 1L..ROUNDS) { connectionsRound(it) }
    }

    @Test
    fun clientsAndServersSurviveChangedConnections() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("connectionChanges", 1L..ROUNDS) { connectionChangesRound(it) }
    }

    @Test
    fun clientsOfAProxyGetTheirOwnAnswers() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("proxyLoss", 1L..ROUNDS) { proxyLossRound(it) }
    }

    @Test
    fun aProxySurvivesChangedMessages() = runTest(timeout = FUZZ_TIMEOUT) {
        fuzz("proxyChanges", 1L..ROUNDS) { proxyChangesRound(it) }
    }

    private companion object {
        const val ROUNDS = 8L
    }
}
