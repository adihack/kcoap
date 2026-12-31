package dev.kcoap.coap.interop

import dev.kcoap.coap.stack.EndpointEvent

/**
 * How long the interop soaks run (L9 and the K soak of docs/plan-qblock-and-platforms.md §1.5), and what they must
 * show: a body in each direction that lost blocks and completed all the same ([recovered]). In `scripts/test interop`
 * a soak does [RUNS] runs, and more only until it has seen both; the nightly soak does [NIGHTLY_RUNS], and asks for
 * more such bodies. Gradle turns it on with `-Pkcoap.soak=true` (the system property `kcoap.soak` of the test JVM;
 * docs/testing.md).
 */
object Soak {
    /** Runs of each soak in the ordinary interop suite, when it has recovered a body of each direction by then. */
    const val RUNS: Int = 3

    /**
     * Runs after which the ordinary suite fails a direction in which no body was recovered. A lossy path may defeat
     * any single body, and libcoap gives up some that kcoap handles correctly, so no single run has to complete; but
     * where recovery works, this many runs without one such body are less likely than one in a thousand.
     */
    const val MOST_RUNS: Int = 10

    /** Runs of each soak in the nightly soak. */
    const val NIGHTLY_RUNS: Int = 20

    /**
     * The JUnit timeout of a soak in minutes, in place of the five minutes every other test gets: 20 runs take up to
     * half an hour, mostly libcoap's timers.
     */
    const val LIMIT_MINUTES: Long = 75

    /** Whether this is the nightly soak. */
    val isNightly: Boolean get() = System.getProperty("kcoap.soak") == "true"

    /** Calls [run] with the number of each run from 0, until the soak is over or [isEnough]; returns how many ran. */
    fun repeat(isEnough: () -> Boolean, run: (Int) -> Unit): Int {
        var runs = 0
        while (if (isNightly) runs < NIGHTLY_RUNS else runs < RUNS || runs < MOST_RUNS && !isEnough()) run(runs++)
        return runs
    }

    /** How many bodies a direction must recover at least: one, or [nightly] in the nightly soak. */
    fun least(nightly: Int): Int = if (isNightly) nightly else 1

    /**
     * Whether missing blocks of the body transferred during [events] were asked for, by the peer ([byPeer]) or by
     * kcoap. Only such a body counts for a soak: one in twelve of 24 blocks loses none at 10 %, and completes without
     * any loss recovery.
     */
    fun recovered(events: List<EndpointEvent>, byPeer: Boolean): Boolean =
        synchronized(events) { events.any { it is EndpointEvent.QBlockRecovery && it.isRequestedByPeer == byPeer } }
}
