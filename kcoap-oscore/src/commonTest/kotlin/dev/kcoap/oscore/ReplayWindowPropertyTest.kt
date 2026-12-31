package dev.kcoap.oscore

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * [ReplayWindow] against the text of RFC 6347 §4.1.2.6 written down as slowly as possible: a set of every number that
 * was accepted. RFC 8613 §7.4 rests on it for every request, so the bit arithmetic is checked for every window size and
 * with jumps around the size of the window and of a Long, where shifts go wrong.
 */
class ReplayWindowPropertyTest {
    /** The rule itself. [floor] is the lower limit after [ReplayWindow.initializeAt]. */
    private class Model(private val size: Int) {
        private val accepted = mutableSetOf<Long>()
        private var floor = -1L
        private val highest: Long get() = maxOf(floor, accepted.maxOrNull() ?: -1)

        fun accept(sequence: Long): Boolean =
            sequence > floor && sequence > highest - size && accepted.add(sequence)

        fun initializeAt(sequence: Long) {
            accepted.clear()
            floor = sequence
        }
    }

    @Test
    fun rfc6347Section4_1_2_6AcceptsExactlyWhatTheRuleSays() {
        val random = Random(0x6347)
        for (size in 1..64) {
            repeat(4) { round ->
                val window = ReplayWindow(size)
                val model = Model(size)
                var highest = -1L
                repeat(150) { step ->
                    if (round == 3 && step % 50 == 49) {
                        // Appendix B.1.2 may set a lower limit below, at or above what was received.
                        highest = maxOf(0, highest + random.nextLong(-70, 70))
                        window.initializeAt(highest)
                        model.initializeAt(highest)
                    }
                    val sequence = maxOf(0, highest + jump(random, size))
                    val expected = model.accept(sequence)
                    val label = "window $size, isReplay($sequence) after $highest"
                    assertEquals(!expected, window.isReplay(sequence), label)
                    assertEquals(expected, window.accept(sequence), "window $size, accept($sequence) after $highest")
                    assertEquals(true, window.isReplay(sequence), "window $size: $sequence is known now")
                    if (expected) highest = maxOf(highest, sequence)
                    assertEquals(highest, window.highest)
                }
            }
        }
    }

    /** Mostly small steps back and forth, often a step of about the window, 64 or 128, now and then a long one. */
    private fun jump(random: Random, size: Int): Long = when (random.nextInt(10)) {
        in 0..4 -> random.nextLong(-size - 2L, 3)
        5 -> size + random.nextLong(-1, 2)
        6 -> 64 + random.nextLong(-1, 2)
        7 -> 128 + random.nextLong(-1, 2)
        8 -> 1
        else -> random.nextLong(1, 1L shl 33)
    }
}
