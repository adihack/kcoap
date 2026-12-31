package dev.kcoap.edhoc.oscore.fuzz

import dev.kcoap.coap.fuzz.longFuzz
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import org.junit.jupiter.api.Timeout

/** The rounds of [EdhocEndpointFuzzTest] for as many seeds as `-Pkcoap.fuzz=<rounds>` says; skipped without (docs/testing.md). */
@Timeout(60, unit = TimeUnit.MINUTES)
class LongFuzzTest {
    @Test
    fun edhoc() = longFuzz("edhoc") { edhocRound(it) }
}
