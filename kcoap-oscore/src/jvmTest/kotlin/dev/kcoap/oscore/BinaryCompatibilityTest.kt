package dev.kcoap.oscore

import kotlin.test.Test
import kotlin.test.assertEquals

/** Code compiled against 0.1.0 calls the signatures of 0.1.0. */
class BinaryCompatibilityTest {
    @Test
    fun theRepositoryStillHasTheConstructorWithoutArguments() {
        val constructor = InMemoryContextRepository::class.java.getConstructor()
        assertEquals(InMemoryContextRepository::class, constructor.newInstance()::class)
    }
}
