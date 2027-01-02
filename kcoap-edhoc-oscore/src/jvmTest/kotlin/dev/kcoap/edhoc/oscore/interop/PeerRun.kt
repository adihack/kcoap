package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborText
import dev.kcoap.cbor.CborValue
import dev.kcoap.common.hexToBytes
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * What the client of a foreign peer did: the [results] of its steps, in their order, and its [log]. The client programs
 * in `interop/` print a line for each step, `result CODE HEX[,HEX...]` or `error TEXT`.
 */
internal class PeerRun(val results: List<Step>, val log: String) {
    /** The code and payloads of the answer to one step, more than one for an observation, or the [error] it ended with. */
    class Step(val code: String?, val payloads: List<ByteArray>, val error: String?) {
        val payload: ByteArray get() = payloads.single()
        val text: String get() = payload.decodeToString()

        /**
         * Checks that an observation brought [size] states, which end with a number that counts up, and no older one
         * after a newer. One may come twice, but not three times: the servers count up first and notify then, so what a
         * handler answers in between already has the state that the notification brings (RFC 7641 §4.5 allows that).
         */
        fun assertCountsUp(size: Int) {
            val counts = payloads.map { it.decodeToString().substringAfterLast(' ').toInt() }
            assertEquals(size, counts.size, "$this")
            assertEquals(counts.sorted(), counts, "an older state after a newer one: $this")
            assertTrue(counts.zip(counts.drop(2)).all { (one, later) -> later > one }, "nothing new: $this")
        }

        override fun toString(): String = error ?: "$code ${payloads.map { it.decodeToString() }}"
    }

    override fun toString(): String = "$results\n$log"

    companion object {
        /** The body of the servers' `/big`, and what a step `PUT <path> @3000` sends. */
        val BIG: ByteArray = ByteArray(3000) { ('a' + it % 26).code.toByte() }

        /** Reads the lines of [result], and fails when they are not as many as [steps]. */
        fun of(result: Container.Result, steps: Int): PeerRun {
            val lines = result.stdout.lines().filter { it.startsWith("result ") || it.startsWith("error ") }
            check(lines.size == steps) { "${lines.size} results for $steps steps:\n${result.output}" }
            return PeerRun(lines.map(::step), result.output)
        }

        private fun step(line: String): Step {
            if (line.startsWith("error ")) return Step(null, emptyList(), line.removePrefix("error "))
            val (code, payloads) = line.removePrefix("result ").split(' ', limit = 2)
            return Step(code, payloads.split(',').map { it.hexToBytes() }, null)
        }
    }
}

/** A CBOR map with text keys, of which the configurations of the peers consist. */
internal fun textMap(vararg entries: Pair<String, CborValue>): CborMap =
    CborMap(entries.map { (key, value) -> CborText(key) to value })
