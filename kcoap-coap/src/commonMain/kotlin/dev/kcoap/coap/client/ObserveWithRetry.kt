package dev.kcoap.coap.client

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.ZERO
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Observes as [CoapClient.observe] does and begins again whenever that ended for a reason that may pass, until the collector
 * stops. For an application that shows the state of a device for hours while the phone moves between networks and the device
 * restarts:
 *
 * ```
 * client.observeWithRetry(CoapRequest(CoapCode.GET, uri)) { showOffline() }
 *     .collect { if (it.isSuccess) show(it.payloadAsText()) }
 * ```
 *
 * - **The pause** before it begins again is the start of [pause] at first, each further one twice as long up to its end, and
 *   up to half as much again by chance, so that the clients of a server that restarts do not come all at once. A state that
 *   arrives sets it back to the start. [CoapEndpoint.networkChanged] ends it and sets it back, and there is none after an
 *   attempt during which the network changed.
 * - **[onInterruption]** hears of each failure before the pause; it must not block. The first state after that says that the
 *   observation is back, and is passed on also when it is the same as before.
 * - **Keys.** A server that restarted may have lost the keys of OSCORE, and refuses every registration then. [renewKeys] gets
 *   new ones, which usually means to run EDHOC and to install what comes of it. It runs after the pause when two
 *   registrations in a row were refused, since one may be for another reason, such as a message that arrived twice; and
 *   after the first one when there were no keys to send it with. Without it the second such failure in a row ends the
 *   flow, with [CoapException.Reason.UNVERIFIED_RESPONSE] or [CoapException.Reason.SECURITY]. kcoap-oscore's
 *   `ClientRederivation` needs none. What [renewKeys] throws ends the flow, but for a [CoapException] that may pass.
 * - **Errors of the server** are elements of the flow, as with [CoapClient.observe]. It goes on after those that may pass:
 *   4.29, 5.00, 5.02, 5.03 and 5.04, which a proxy sends for a server that is away. After a 4.29 or 5.03 it waits for
 *   [CoapResponse.retryAfter] as well, an hour at most, as anybody may have sent it where nothing protects the messages.
 *
 * The flow completes as that of [CoapClient.observe] does when the server ends the observation with any other response, such
 * as 4.04, or does not let the resource be observed. It fails when asking again does not help: the endpoint closed, has no
 * transport for the request or no resolver for the name in it, the server breaks the protocol, or the representation could
 * not be downloaded three times in a row, as when it is larger than [CoapClientConfig.maxResponseBodySize].
 *
 * An observation that Q-Block carries ([CoapClientConfig.qBlock]) does not find out over UDP that its server restarted, so
 * this does not begin again either.
 *
 * @throws IllegalArgumentException when [pause] does not begin above zero.
 */
public fun CoapClient.observeWithRetry(
    request: CoapRequest,
    pause: ClosedRange<Duration> = 2.seconds..1.minutes,
    renewKeys: (suspend () -> Unit)? = null,
    onInterruption: (CoapException) -> Unit = {},
): Flow<CoapResponse> {
    require(pause.start.isPositive() && !pause.isEmpty()) {
        "The pause must begin above zero and not end before that: $pause"
    }
    return flow {
        var next = pause.start
        // Both in a row, without a state in between.
        var refusals = 0
        var failedBodies = 0
        while (true) {
            val network = endpoint.networkChanges.value
            var last: CoapResponse? = null
            var failure: Throwable? = null
            val attempt = flow {
                if (refusals >= ENOUGH_REFUSALS) {
                    renewKeys?.invoke()
                    refusals = 0
                }
                emitAll(observe(request))
            }
            // Not what the collector throws: that passes through `catch`.
            emitAll(
                attempt.onEach {
                    last = it
                    if (it.isSuccess) {
                        next = pause.start
                        refusals = 0
                        failedBodies = 0
                    }
                }.catch { failure = it },
            )
            var asked = ZERO
            when (val cause = failure) {
                null -> {
                    if (last?.code !in PASSING_CODES) return@flow
                    asked = (last?.retryAfter ?: ZERO).coerceAtMost(LONGEST_RETRY_AFTER)
                }
                else -> {
                    if (cause !is CoapException || endpoint.isClosed) throw cause
                    when {
                        // The second refusal is to another message, in a context that is the newest one: the keys are lost.
                        isRefusal(cause) -> {
                            // Once there was a state, it says that newer keys took the place of the observation's.
                            val hasNoKeys = cause.reason == CoapException.Reason.SECURITY && last == null
                            refusals = if (hasNoKeys && renewKeys != null) ENOUGH_REFUSALS else refusals + 1
                            if (refusals >= ENOUGH_REFUSALS && renewKeys == null) throw cause
                        }
                        cause.reason == CoapException.Reason.BLOCKWISE_FAILED ->
                            if (++failedBodies >= MOST_FAILED_BODIES) throw cause
                        cause.reason == CoapException.Reason.UNRESOLVED_HOST ->
                            if (config.resolver === EndpointResolver.Default) throw cause
                        cause.reason !in PASSING -> throw cause
                    }
                    onInterruption(cause)
                }
            }
            val extra = next * (MOST_EXTRA * endpoint.config.random.nextDouble())
            val changed = withTimeoutOrNull(asked + next + extra) { endpoint.networkChanges.first { it != network } }
            next = if (changed != null) pause.start else minOf(next * 2, pause.endInclusive)
        }
    }
}

/** Whether the server does not know the client's keys, or there are none: asking again with the same does not help. */
private fun isRefusal(failure: CoapException): Boolean =
    failure.reason == CoapException.Reason.UNVERIFIED_RESPONSE || failure.cause is MessageSecurityException

/** The most that chance adds to a pause, as a part of it. */
private const val MOST_EXTRA = 0.5

/** How many refusals in a row say that the keys are lost. */
private const val ENOUGH_REFUSALS = 2

/** After how many downloads in a row that failed the next one is not expected to work either. */
private const val MOST_FAILED_BODIES = 3

private val LONGEST_RETRY_AFTER = 1.hours

private val PASSING = setOf(
    CoapException.Reason.TRANSMISSION_TIMEOUT,
    CoapException.Reason.RESPONSE_TIMEOUT,
    CoapException.Reason.RESET,
    CoapException.Reason.SESSION_ENDED,
    CoapException.Reason.CONNECTION_CLOSED,
    CoapException.Reason.IDENTIFIERS_EXHAUSTED,
)

private val PASSING_CODES = setOf(
    CoapCode.TOO_MANY_REQUESTS,
    CoapCode.INTERNAL_SERVER_ERROR,
    CoapCode.BAD_GATEWAY,
    CoapCode.SERVICE_UNAVAILABLE,
    CoapCode.GATEWAY_TIMEOUT,
)
