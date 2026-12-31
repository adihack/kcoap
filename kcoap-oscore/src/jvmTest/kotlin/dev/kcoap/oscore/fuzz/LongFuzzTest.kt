package dev.kcoap.oscore.fuzz

import dev.kcoap.coap.fuzz.longFuzz
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import org.junit.jupiter.api.Timeout

/** The rounds of [OscoreEndpointFuzzTest] for as many seeds as `-Pkcoap.fuzz=<rounds>` says; skipped without (docs/testing.md). */
@Timeout(60, unit = TimeUnit.MINUTES)
class LongFuzzTest {
    @Test
    fun oscore() = longFuzz("oscore") { oscoreRound(it) }

    @Test
    fun rederivation() = longFuzz("rederivation") { rederivationRound(it) }
}
