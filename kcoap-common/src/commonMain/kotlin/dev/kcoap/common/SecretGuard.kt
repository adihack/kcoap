package dev.kcoap.common

import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.decrementAndFetch

/**
 * Lets one thread destroy [secrets] while others copy them: a copy is whole, or there is none.
 *
 * A volatile flag that is set before the wipe and read after the copy does not do that. Only a processor that keeps
 * plain reads and writes in order, as those of x86 do, makes the copy see the secret when the flag is still clear
 * after it. On ARM the copy may hold zeros even so, and zeros are a valid key that everybody knows. Here the readers
 * are counted, and the last one wipes when [destroy] found them at work.
 */
@InternalKcoapApi
@OptIn(ExperimentalAtomicApi::class)
public class SecretGuard(private vararg val secrets: ByteArray) {
    /** How many are reading, and with [DESTROYED] whether anybody still may begin to. */
    private val state = AtomicInt(0)

    /** Whether [destroy] was called. */
    public val isDestroyed: Boolean get() = state.load() < 0

    /**
     * What [copy] returns, which reads the secrets, or null once they are [destroyed][destroy]. They stay whole until
     * [copy] is done, so it should do no more than its name says.
     */
    public fun <T : Any> read(copy: () -> T): T? {
        change { readers -> readers + 1 } ?: return null
        try {
            return copy()
        } finally {
            if (state.decrementAndFetch() == DESTROYED) wipe()
        }
    }

    /**
     * Overwrites the secrets, at once or when those are done who read them now. From here on nobody can [read] them.
     * Calling it again does nothing.
     */
    public fun destroy() {
        if (change { readers -> readers or DESTROYED } == 0) wipe()
    }

    /** Changes the number of readers unless the secrets are destroyed. Returns what it was, or null if they are. */
    private inline fun change(next: (Int) -> Int): Int? {
        while (true) {
            val readers = state.load()
            if (readers < 0) return null
            if (state.compareAndSet(readers, next(readers))) return readers
        }
    }

    private fun wipe(): Unit = secrets.forEach { it.wipe() }

    private companion object {
        /** The sign bit, which no number of readers reaches. */
        const val DESTROYED = Int.MIN_VALUE
    }
}
