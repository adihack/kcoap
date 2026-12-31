package dev.kcoap.coap.fuzz

import java.util.concurrent.TimeUnit
import kotlin.test.Test
import org.junit.jupiter.api.Timeout

/**
 * The rounds of [EndpointFuzzTest] for as many seeds as `-Pkcoap.fuzz=<rounds>` says, from `-Pkcoap.fuzz.seed` on, or
 * from the clock, so that each run tries others (docs/testing.md); skipped without. Each test is one target, by the
 * name a failure prints.
 */
@Timeout(60, unit = TimeUnit.MINUTES)
class LongFuzzTest {
    @Test
    fun datagramServer() = longFuzz("datagramServer") { datagramServerRound(it) }

    @Test
    fun datagramLoss() = longFuzz("datagramLoss") { datagramLossRound(it) }

    @Test
    fun datagramChanges() = longFuzz("datagramChanges") { datagramChangesRound(it) }

    @Test
    fun connections() = longFuzz("connections") { connectionsRound(it) }

    @Test
    fun connectionChanges() = longFuzz("connectionChanges") { connectionChangesRound(it) }

    @Test
    fun proxyLoss() = longFuzz("proxyLoss") { proxyLossRound(it) }

    @Test
    fun proxyChanges() = longFuzz("proxyChanges") { proxyChangesRound(it) }
}
