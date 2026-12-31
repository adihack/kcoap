package dev.kcoap.common

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The order of the steps, in one thread. Threads race in the tests of the classes that use the guard. */
class SecretGuardTest {
    private val key = byteArrayOf(1, 2, 3)
    private val salt = byteArrayOf(4, 5)
    private val guard = SecretGuard(key, salt)

    @Test
    fun secretsAreReadUntilTheyAreDestroyed() {
        repeat(2) { assertContentEquals(byteArrayOf(1, 2, 3), guard.read { key.copyOf() }) }
        assertFalse(guard.isDestroyed)
        guard.destroy()
        assertTrue(guard.isDestroyed)
        assertWiped()
        assertNull(guard.read<ByteArray> { throw AssertionError("nobody reads wiped secrets") })
        guard.destroy()
        assertTrue(guard.isDestroyed)
    }

    /** What a flag cannot promise: the copy that has begun is whole, although the secrets are destroyed meanwhile. */
    @Test
    fun aCopyThatHasBegunIsWhole() {
        val copy = guard.read {
            guard.destroy()
            assertTrue(guard.isDestroyed)
            assertNull(guard.read { key.copyOf() })
            key.copyOf() + salt
        }
        assertContentEquals(byteArrayOf(1, 2, 3, 4, 5), copy)
        assertWiped()
    }

    @Test
    fun theLastOfSeveralReadersWipes() {
        guard.read {
            guard.read {
                guard.destroy()
                guard.destroy()
            }
            assertContentEquals(byteArrayOf(1, 2, 3), key)
        }
        assertWiped()
    }

    @Test
    fun aCopyThatFailsDoesNotKeepTheSecrets() {
        assertFailsWith<IllegalArgumentException> { guard.read<ByteArray> { throw IllegalArgumentException() } }
        assertContentEquals(byteArrayOf(1, 2, 3), key)
        assertFailsWith<IllegalArgumentException> {
            guard.read<ByteArray> {
                guard.destroy()
                throw IllegalArgumentException()
            }
        }
        assertWiped()
    }

    private fun assertWiped() {
        assertContentEquals(ByteArray(3), key)
        assertContentEquals(ByteArray(2), salt)
    }
}
