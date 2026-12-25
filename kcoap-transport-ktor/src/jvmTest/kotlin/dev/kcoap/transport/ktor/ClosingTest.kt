package dev.kcoap.transport.ktor

import kotlin.test.Test
import kotlin.test.assertEquals

class ClosingTest {
    /** Nobody waits for the close of a connection whose caller has gone, and Android ends an application for this. */
    @Test
    fun aCloseThatFailsIsOverAndNoUncaughtException() = real {
        val before = Thread.getDefaultUncaughtExceptionHandler()
        val uncaught = mutableListOf<Throwable>()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
        try {
            var runs = 0
            val closing = Closing {
                runs++
                error("the provider failed")
            }
            repeat(2) { closing.await() }
            assertEquals(1, runs)
            assertEquals(emptyList(), uncaught)
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(before)
        }
    }
}
