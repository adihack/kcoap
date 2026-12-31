package dev.kcoap.edhoc

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame

/**
 * Both state machines at every point of a handshake, given every message at every moment: its own out of order or
 * twice, those of another session of the same two peers, its own reflected, an error, and garbage. RFC 9528 §5.1
 * and §8.1: a session, and with it the keys, comes out of a complete run in the right order and of nothing else.
 */
class EdhocStateMachineTest {
    private val backend = DefaultCryptoBackend()

    /** What is no message of a handshake: nothing, a truncated or a random one, and errors, whose senders gave up. */
    private val unexpected = listOf(
        byteArrayOf(),
        byteArrayOf(0x40),
        ByteArray(80) { 0x58 },
        EdhocError.unspecified("stop").encode(),
        EdhocError.unknownCredentialReferenced().encode(),
        EdhocError.wrongSelectedCipherSuite(listOf(99)).encode(),
    )

    /** One handshake that can stop after any of its eight steps. */
    private inner class Run(configs: Pair<EdhocInitiatorConfig, EdhocResponderConfig>) {
        val initiator = EdhocInitiator(configs.first, backend)
        val responder = EdhocResponder(configs.second, backend)

        /** message_1 to message_4, as far as they exist. */
        val messages = mutableListOf<ByteArray>()

        suspend fun step(number: Int) {
            when (number) {
                0 -> messages += initiator.createMessage1()
                1 -> responder.processMessage1(messages[0])
                2 -> messages += responder.createMessage2()
                3 -> initiator.processMessage2(messages[1])
                4 -> messages += initiator.createMessage3().bytes
                5 -> responder.processMessage3(messages[2])
                6 -> messages += responder.createMessage4()
                else -> initiator.processMessage4(messages[3])
            }
        }

        /** Checks that each side has a session exactly when [steps] steps are enough for it. */
        fun assertSessionsAfter(steps: Int) {
            assertEquals(steps >= 5, initiator.session != null, "session of the Initiator after $steps steps")
            assertEquals(steps >= 6, responder.session != null, "session of the Responder after $steps steps")
        }
    }

    private suspend fun runTo(configs: Pair<EdhocInitiatorConfig, EdhocResponderConfig>, steps: Int): Run =
        Run(configs).also { run -> repeat(steps) { run.step(it) } }

    /** A call to one of the two machines: [phase] is the only one that takes it. */
    private class Call(
        val name: String,
        val phase: EdhocPhase,
        val phaseOf: (Run) -> EdhocPhase,
        val make: suspend (Run) -> Unit,
    )

    /** Every operation of both machines, those that take a message with [message]. */
    private fun calls(message: ByteArray): List<Call> = listOf(
        Call("I.createMessage1", EdhocPhase.START, { it.initiator.phase }) { it.initiator.createMessage1() },
        Call("I.processMessage2", EdhocPhase.WAIT_M2, { it.initiator.phase }) { it.initiator.processMessage2(message) },
        Call("I.createMessage3", EdhocPhase.VERIFIED_M2, { it.initiator.phase }) { it.initiator.createMessage3() },
        Call("I.processMessage4", EdhocPhase.COMPLETED, { it.initiator.phase }) {
            it.initiator.processMessage4(message)
        },
        Call("R.processMessage1", EdhocPhase.START, { it.responder.phase }) { it.responder.processMessage1(message) },
        Call("R.createMessage2", EdhocPhase.VERIFIED_M1, { it.responder.phase }) { it.responder.createMessage2() },
        Call("R.processMessage3", EdhocPhase.WAIT_M3, { it.responder.phase }) { it.responder.processMessage3(message) },
        Call("R.createMessage4", EdhocPhase.COMPLETED, { it.responder.phase }) { it.responder.createMessage4() },
    )

    private suspend fun forEveryMethod(
        test: suspend (Pair<EdhocInitiatorConfig, EdhocResponderConfig>, String) -> Unit,
    ) {
        for (method in EdhocMethod.entries) {
            val suite = if (method.value % 2 == 0) CipherSuite.SUITE_0 else CipherSuite.SUITE_2
            test(Fixtures.configs(backend, method, suite), "$method")
        }
    }

    /** What a machine cannot take in its phase it refuses without a trace: the run goes on to the same keys. */
    @Test
    fun callsOutOfPhaseChangeNothingAtAnyPoint() = runTest {
        forEveryMethod { configs, name ->
            val other = runTo(configs, STEPS)
            for (steps in 0..STEPS) {
                val run = runTo(configs, steps)
                for (message in run.messages + other.messages) {
                    for (call in calls(message)) {
                        val phases = run.initiator.phase to run.responder.phase
                        if (call.phaseOf(run) == call.phase) continue
                        val label = "$name: ${call.name} after $steps steps"
                        assertFailsWith<IllegalStateException>(label) { call.make(run) }
                        assertEquals(phases, run.initiator.phase to run.responder.phase, label)
                        run.assertSessionsAfter(steps)
                    }
                }
                for (step in steps until STEPS) run.step(step)
                val session = assertNotNull(run.initiator.session)
                assertContentEquals(session.prkOut(), assertNotNull(run.responder.session).prkOut())
                val otherKey = other.initiator.session!!.prkOut()
                assertFalse(session.prkOut().contentEquals(otherKey), "two sessions, two keys")
            }
        }
    }

    /**
     * A message that is not the one the machine waits for ends the session: no keys come out, not even when the right
     * message comes afterwards.
     */
    @Test
    fun aWrongMessageEndsTheSessionForGood() = runTest {
        forEveryMethod { configs, name ->
            val other = runTo(configs, STEPS)
            // After so many steps this machine waits for that message.
            for ((steps, expected) in listOf(1 to 1, 3 to 1, 5 to 2, 7 to 3)) {
                // With message_2 there, the Initiator still waits for it after step 3; message_1 is anybody's.
                val ofThisRun = runTo(configs, steps).messages.indices - expected
                val wrong = ofThisRun.map { index -> { run: Run -> run.messages[index] } } +
                    (other.messages + unexpected).map { message -> { _: Run -> message } }
                for ((index, choose) in wrong.withIndex()) {
                    val run = runTo(configs, steps)
                    val label = "$name: wrong message $index instead of message_${expected + 1} after $steps steps"
                    assertFailsWith<EdhocException>(label) { receive(run, expected, choose(run)) }
                    assertAborted(run, expected, label)
                    // The genuine message is there in the runs that got that far.
                    run.messages.getOrNull(expected)?.let { genuine ->
                        assertFailsWith<IllegalStateException>(label) { receive(run, expected, genuine) }
                        assertAborted(run, expected, label)
                    }
                }
            }
        }
    }

    private suspend fun receive(run: Run, message: Int, bytes: ByteArray) {
        when (message) {
            1 -> run.initiator.processMessage2(bytes)
            2 -> run.responder.processMessage3(bytes)
            else -> run.initiator.processMessage4(bytes)
        }
    }

    private fun assertAborted(run: Run, message: Int, label: String) {
        val (phase, session, failure) = if (message == 2) {
            Triple(run.responder.phase, run.responder.session, run.responder.failure)
        } else {
            Triple(run.initiator.phase, run.initiator.session, run.initiator.failure)
        }
        assertEquals(EdhocPhase.ABORTED, phase, label)
        assertNull(session, label)
        assertNotNull(failure, label)
    }

    /** complete() and abort() at every point: the first ends a completed session only, after the second there is none. */
    @Test
    fun completeAndAbortAtEveryPoint() = runTest {
        val configs = Fixtures.configs(backend, EdhocMethod.STATIC_DH_STATIC_DH, CipherSuite.SUITE_0)
        for (steps in 0..STEPS) {
            val run = runTo(configs, steps)
            val phases = run.initiator.phase to run.responder.phase
            val sessions = run.initiator.session to run.responder.session
            run.initiator.complete()
            run.responder.complete()
            assertEquals(phases, run.initiator.phase to run.responder.phase, "complete() after $steps steps")
            assertSame(sessions.first, run.initiator.session)
            assertSame(sessions.second, run.responder.session)
            run.assertSessionsAfter(steps)
            // Without the key for message_4 there is none, in either direction.
            if (run.responder.phase == EdhocPhase.COMPLETED) {
                assertFailsWith<IllegalStateException> { run.responder.createMessage4() }
            }
            if (run.initiator.phase == EdhocPhase.COMPLETED) {
                assertFailsWith<IllegalStateException> { run.initiator.processMessage4(byteArrayOf(0x40)) }
            }

            run.initiator.abort("stop")
            run.responder.abort("stop")
            assertNull(run.initiator.session)
            assertNull(run.responder.session)
            for (call in calls(byteArrayOf(0x40))) {
                assertFailsWith<IllegalStateException>("${call.name} after abort()") { call.make(run) }
            }
        }
    }

    private companion object {
        const val STEPS = 8
    }
}
