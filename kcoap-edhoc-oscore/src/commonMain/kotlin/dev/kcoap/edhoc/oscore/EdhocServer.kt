package dev.kcoap.edhoc.oscore

import dev.kcoap.cbor.CborReader
import dev.kcoap.cbor.CborType
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.common.KcoapException
import dev.kcoap.common.asException
import dev.kcoap.common.toHex
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.ConnectionIdentifierProvider
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocResponder
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.EdhocSession
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SequenceNumberStore
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * The server (EDHOC Responder) side of EDHOC over CoAP: runs one [EdhocResponder] per session, keyed by
 * the C_R it chose, and turns every completed session into an OSCORE context in [contexts].
 *
 * - [handle] is the logic of the EDHOC resource (RFC 9528 Appendix A.2): message_1 starts a session and
 *   gets message_2, message_3 completes it (with message_4 when [sendMessage4] is set). [EdhocResource]
 *   mounts it in a CoAP server.
 * - [completeCombined] completes a session from the message_3 of an EDHOC + OSCORE request (RFC 9668), for
 *   [CombinedRequestServer].
 *
 * [contexts] is any [MutableSecurityContextRepository], usually the one the server's `OscoreServer` finds
 * contexts in. Contexts from EDHOC accumulate there, one per completed handshake, and this server never removes
 * them, so the repository needs a bound, as
 * [InMemoryContextRepository][dev.kcoap.oscore.InMemoryContextRepository] has: an evicted client only runs a new
 * handshake (its requests get OSCORE's 4.01 or 4.00, as [MutableSecurityContextRepository] explains). When the
 * repository has no room for a context, the handshake fails with an EDHOC error.
 *
 * A session is established all or nothing: when deriving its context, adding it to [contexts] or telling
 * [listener] fails or is cancelled, the context is taken out of [contexts] again, the session's secrets are
 * wiped (RFC 9528 §9.8), and the client gets an EDHOC error, so neither side keeps a context of a handshake
 * that failed. A failure of this side, such as a repository that throws, or a repository, credential resolver or
 * EAD handler whose own `withTimeout` expires, is answered with "EDHOC failed" in a 5.00 response (RFC 9528 Appendix
 * A.2.3), its cause logged.
 *
 * C_R is chosen as RFC 9668 §4.1.2 requires: unused by other sessions, different from C_I, and not the
 * Recipient ID of a context in [contexts]. It is reserved in the same locked step that checks it, before
 * message_2 is composed, and stays reserved until the session's OSCORE context is in [contexts], so
 * concurrent handshakes of this server never share a C_R or collide with a context it is adding. The
 * context is added only if its Recipient ID is still free ([MutableSecurityContextRepository.addIfAbsent]):
 * when another writer of [contexts], such as a second EdhocServer for another application profile (RFC 9668
 * §5) or the application, took it meanwhile, the handshake fails with an EDHOC error instead of replacing
 * that context.
 *
 * C_R is random and one byte long as long as there are free ones, since the client's requests carry it afterwards. Set
 * [EdhocResponderConfig.connectionIdentifiers] to choose it yourself; what is taken already is asked for again, up to
 * 16 times. **Behind a proxy choose longer ones**, as [ConnectionIdentifierProvider] shows: all clients are one peer
 * there, and whoever sends a message_3 with the C_R of a session that waits, by trying them all, ends that session.
 *
 * Until message_3 is verified, nothing about the client is authenticated, so the state it can make the
 * server keep is bounded (RFC 9528 §9.7):
 * - A session waits for message_3 only from the peer that sent message_1. A message_3, an error message
 *   or an EDHOC + OSCORE request from any other peer is answered as for an unknown C_R, costs no
 *   cryptography and leaves the session waiting. Only this unauthenticated state is bound to the peer's
 *   address; OSCORE contexts are not.
 * - At most [maxPendingSessions] sessions are in progress, at most [maxPendingSessionsPerPeer] of them for
 *   one peer. A peer is its address and port (for DTLS, its session), so a host sending from many ports
 *   counts as many peers. A message_1 beyond the per-peer bound is refused before any processing, with an
 *   EDHOC error in a 5.00 response, and reported as [EdhocServerEvent.LimitReached].
 * - When all [maxPendingSessions] places are taken, the session that has waited longest for message_3 is
 *   dropped for the new one if it has waited longer than [pendingSessionGracePeriod], its secrets wiped
 *   and [EdhocServerEvent.SessionEvicted] reported. Only when no session has waited that long is the new
 *   one refused as above. A client whose message_3 arrives within the grace period is never evicted.
 * - A session that has not received message_3 within [pendingSessionLifetime] expires; its secrets are
 *   wiped and [EdhocServerEvent.SessionExpired] reported.
 * - A request body of more than [maxRequestBodySize] bytes is refused unread, with 4.13 and the limit in Size1.
 *
 * - Once [addressVerificationThreshold] sessions are in progress, a client whose address may be spoofed gets a 4.01
 *   with an Echo option instead of message_2 (RFC 9528 Appendix A.2, RFC 9175 §2.4), before any EDHOC processing and
 *   without taking a place. A client that sends its message_1 again with that Echo value, as kcoap's does by itself,
 *   has shown that it receives at its address and goes on: under load the handshake takes one round trip more. Over a
 *   connection or DTLS nothing is asked.
 *
 * So a flood of message_1 from spoofed addresses costs the cryptography of [addressVerificationThreshold] handshakes per
 * [pendingSessionLifetime] and one HMAC for each message beyond them, and the places above the threshold stay free for
 * clients that answer. A flood from addresses the attacker holds meets the bounds above.
 *
 * Thread safe: one server handles the messages of any number of sessions at once. When several message_3 for one
 * session arrive together, one of them is processed.
 *
 * The cipher suites [config] names are narrowed once to those [crypto] runs, on first use, and the answer is
 * kept with [config] for every later session (docs/adr/0001-crypto-capabilities.md).
 *
 * @param contexts where the OSCORE context of every completed session goes, and where C_R is checked
 *   against the Recipient IDs in use. A context outlives the credential that the client authenticated with, unless
 *   [ExpiringContexts] is around the repository.
 * @param pendingSessionLifetime how long a session waits for message_3: by default MAX_TRANSMIT_WAIT
 *   (93 s, RFC 7252 §4.8.2), about as long as a client retransmits message_3 and waits for its answer.
 * @param pendingSessionGracePeriod how long a session waiting for message_3 is safe from eviction: by
 *   default 10 s, a round trip and the client's processing of message_2 with time to spare. Give it at least
 *   [pendingSessionLifetime] to never evict, so a full server only refuses.
 * @param sequenceStore holds the Sender Sequence Numbers of the contexts this server derives, under their
 *   names "sid=C_I,rid=C_R" ([dev.kcoap.oscore.SecurityContextParameters.name]). By default (null) each
 *   context gets its own [EphemeralSequenceNumberStore], which fits EDHOC, whose keys are new with every
 *   session, and goes away with the context. Pass a durable store to resume contexts after a restart, as
 *   [oscoreParameters] describes. A name is unique only among the contexts in [contexts], so do not share
 *   a durable store with contexts kept anywhere else.
 * @param timeSource the clock of [pendingSessionLifetime] and [pendingSessionGracePeriod].
 * @param listener told of every session that completes, with its context.
 * @param keepsSessionKeys whether PRK_out and PRK_exporter stay in the session after [listener] returned, for keys from
 *   its exporter or [EdhocSession.keyUpdate] later on. The listener owns the session then and calls
 *   [EdhocSession.destroy] when it needs no more keys from it. By default the server does that as soon as the listener
 *   has returned, since the OSCORE keys could be derived again from them (RFC 9528 §9.8).
 * @param eventListener receives the [EdhocServerEvent]s: limits, and sessions that ended without their message_3. A
 *   handshake that is refused is none of them; the CoAP server's events and the log have it.
 * @param maxRequestBodySize the longest request body [handle] reads, and the longest message_3 of a combined
 *   request: by default 32 KiB, which has room for a message_3 with a chain of three ML-DSA-87 certificates, the
 *   largest kcoap knows. Where credentials go by reference (`kid`, `x5t`), without post-quantum algorithms and
 *   large EAD items, 1 KiB is enough. The CoAP server assembles a body before this limit sees it, up to its own
 *   `maxRequestBodySize`.
 * @param addressVerificationThreshold how many sessions may be in progress before the server asks a client for a
 *   verified address: by default half of [maxPendingSessions], so that nobody pays the extra round trip while the
 *   server is not busy. 0 asks every client, which costs clients without support for Echo (RFC 9175) their access;
 *   [maxPendingSessions] asks once all places are taken, instead of evicting a session, and more than that never
 *   asks. A message_1 that is sent block-wise, which a large EAD_1 or a small block size makes necessary, is asked for
 *   once the server has all of it, and kcoap's client sends all of its blocks again.
 * @param loggerFactory where the server's logger comes from, under [LogTags.EDHOC].
 */
public class EdhocServer(
    private val config: EdhocResponderConfig,
    private val crypto: CryptoBackend,
    private val contexts: MutableSecurityContextRepository,
    private val sendMessage4: Boolean = false,
    private val maxPendingSessions: Int = 64,
    private val maxPendingSessionsPerPeer: Int = 8,
    private val addressVerificationThreshold: Int = (maxPendingSessions + 1) / 2,
    private val pendingSessionLifetime: Duration = TransmissionParameters.Default.maxTransmitWait,
    private val pendingSessionGracePeriod: Duration = 10.seconds,
    private val maxRequestBodySize: Int = DEFAULT_MAX_REQUEST_BODY_SIZE,
    private val sequenceStore: SequenceNumberStore? = null,
    timeSource: TimeSource = TimeSource.Monotonic,
    private val listener: EdhocSessionListener = EdhocSessionListener { _, _ -> },
    private val keepsSessionKeys: Boolean = false,
    eventListener: EdhocServerEventListener = EdhocServerEventListener.None,
    private val loggerFactory: LoggerFactory = LoggerFactory.Global,
) {
    init {
        require(maxPendingSessions > 0) { "maxPendingSessions must be positive" }
        require(maxPendingSessionsPerPeer > 0) { "maxPendingSessionsPerPeer must be positive" }
        require(pendingSessionLifetime.isPositive()) { "pendingSessionLifetime must be positive" }
        require(!pendingSessionGracePeriod.isNegative()) { "pendingSessionGracePeriod must not be negative" }
        require(maxRequestBodySize > 0) { "maxRequestBodySize must be positive" }
        require(addressVerificationThreshold >= 0) { "addressVerificationThreshold must not be negative" }
    }

    private val log = loggerFactory.logger(LogTags.EDHOC).child("server")
    private val pending = PendingSessions(
        maxPendingSessions,
        maxPendingSessionsPerPeer,
        pendingSessionLifetime,
        pendingSessionGracePeriod,
        addressVerificationThreshold,
        timeSource,
        eventListener,
        log,
    )
    private val addressCheck = AddressCheck(crypto, timeSource)

    /** Test hook: sees every session that completes, whoever listens. */
    internal var onSession: (EdhocSession) -> Unit = {}

    /** Sessions waiting for message_3, after dropping the expired ones. */
    public suspend fun pendingSessions(): Int = pending.waitingCount()

    /**
     * Drops the sessions of [peer] that wait for message_3 and wipes their secrets. It is for an application whose
     * transport notices that a peer is gone, of which it hears with [dev.kcoap.coap.stack.EndpointEvent.SessionEnded].
     * Without this they wait for [pendingSessionLifetime] and count against [maxPendingSessionsPerPeer] meanwhile, so a
     * device whose connection keeps breaking during the handshake is refused for a while. The price is that a client
     * that comes back at the same address cannot finish the handshake it began. OSCORE contexts stay.
     */
    public suspend fun forgetPendingSessions(peer: Endpoint) {
        pending.forget(peer)
    }

    /**
     * Answers a POST from [peer] to the EDHOC resource whose body is [payload] and whose Echo option is [echo], null when
     * it has none ([dev.kcoap.coap.OptionSet.echo]) (RFC 9528 Appendix A.2.1):
     * a 2.04 with message_2 for `true, message_1`, a 2.04 with message_4 or without payload for
     * `C_R, message_3`, and a 2.04 for `C_R, error message`, which ends the session.
     *
     * It never throws for anything the peer sent: a malformed payload ([EdhocOverCoap.parseRequest]) and every
     * failed EDHOC step become the EDHOC error response of RFC 9528 Appendix A.2.3, a 4.00, or a 5.00 for a
     * message_1 refused over the bounds on pending sessions and for a failure of this server after message_3
     * (its context repository, sequence number store or [listener] throwing). A payload of more than
     * [maxRequestBodySize] bytes is not read: it gets a plain 4.13 with Size1 (RFC 7959 §2.9.3), and a session
     * it may have been meant for keeps waiting. Only cancellation passes through.
     *
     * Once [addressVerificationThreshold] sessions are in progress, a message_1 from an address that may be spoofed is
     * answered with a 4.01 with an Echo option, until [echo] is a value this server sent to that address in the last
     * 93 s (RFC 9175 §2.4). So a resource of your own that passes null for a request with an Echo option locks such
     * clients out while the server is busy.
     */
    public suspend fun handle(payload: ByteArray, peer: Endpoint, echo: ByteArray?): CoapResponse {
        if (payload.size > maxRequestBodySize) {
            log.debug { "Rejected a request of ${payload.size} bytes from $peer: the limit is $maxRequestBodySize" }
            return CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE)
                .withOptions { size1(maxRequestBodySize.toLong()) }
        }
        val parsed = try {
            EdhocOverCoap.parseRequest(payload)
        } catch (e: EdhocException) {
            log.debug { "Rejected a request of ${log.payload(payload)} from $peer: ${e.message}" }
            return errorResponse(e)
        }
        return when (parsed) {
            is EdhocOverCoap.ServerRequest.NewSession -> {
                val isUnverified = AddressCheck.isSpoofable(peer) && (echo == null || !addressCheck.isVerified(peer, echo))
                startSession(parsed.message1, peer, isUnverified)
            }
            is EdhocOverCoap.ServerRequest.Continuation -> continueSession(parsed.responderId, parsed.message, peer)
        }
    }

    /**
     * Processes the message_3 of an RFC 9668 EDHOC + OSCORE request from [peer] for the session
     * [responderId] (the 'kid' of the request) and returns the new OSCORE context.
     *
     * @throws EdhocException when [peer] has no such session, message_3 is longer than [maxRequestBodySize] (the
     *   session keeps waiting) or does not verify, or this server fails to establish the context; its
     *   [EdhocException.errorMessage] is the error to send, which [CombinedRequestServer] sends in a 5.00 for a
     *   failure of this server, as for [handle].
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun completeCombined(
        responderId: ConnectionIdentifier,
        message3: ByteArray,
        peer: Endpoint,
    ): SecurityContext {
        // Before the session is taken: the sender is not authenticated and must not be able to end it with this.
        if (message3.size > maxRequestBodySize) throw EdhocException(MESSAGE_3_TOO_LARGE)
        val taken = pending.take(responderId, peer) ?: throw EdhocException(UNKNOWN_SESSION)
        return complete(taken, message3)
    }

    /**
     * [completeCombined] for [CombinedRequestServer], which verifies the OSCORE part of the request next: when no
     * session waits for [message3] but [contexts] holds a context for [responderId] and [idContext], the session
     * completed earlier, and message_3 is not processed again. That a context is there proves nothing about [peer],
     * which only OSCORE does, so [completeCombined] itself does not say so to its caller.
     */
    internal suspend fun completeCombinedOnce(
        responderId: ConnectionIdentifier,
        idContext: ByteArray?,
        message3: ByteArray,
        peer: Endpoint,
    ) {
        if (message3.size > maxRequestBodySize) throw EdhocException(MESSAGE_3_TOO_LARGE)
        val taken = pending.take(responderId, peer)
        if (taken != null) {
            complete(taken, message3)
            return
        }
        pending.awaitCompletion(responderId, peer)
        if (contexts.find(responderId.bytes, idContext) == null) throw EdhocException(UNKNOWN_SESSION)
        log.debug { "Session ${responderId.bytes.toHex()} is complete; ignored message_3 from $peer" }
    }

    private suspend fun complete(taken: PendingSessions.Taken, message3: ByteArray): SecurityContext {
        try {
            if (sendMessage4) {
                // RFC 9668 §3.3.1 step 4: the combined request cannot carry message_4.
                taken.responder.abort(MESSAGE_4_REQUIRED)
                throw EdhocException(EdhocError.unspecified(MESSAGE_4_REQUIRED))
            }
            return establish(taken.responder, processMessage3(taken.responder, message3)).first
        } finally {
            withContext(NonCancellable) { pending.release(taken.session) }
        }
    }

    private suspend fun startSession(message1: ByteArray, peer: Endpoint, isUnverified: Boolean): CoapResponse {
        val session = when (val admission = pending.admit(peer, isUnverified)) {
            is PendingSessions.Admission.Admitted -> admission.session
            PendingSessions.Admission.Refused ->
                return EdhocOverCoap.errorResponse(TOO_MANY_SESSIONS.encode(), isServerError = true)
            PendingSessions.Admission.NeedsVerifiedAddress -> {
                log.debug { "Asked $peer to verify its address before message_2" }
                val value = addressCheck.challenge(peer)
                return CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(value) }
            }
        }
        var chosen: ConnectionIdentifier? = null
        val responder = EdhocResponder(
            config.withConnectionIdentifiers { backend, initiatorId ->
                allocate(session, backend, initiatorId).also { chosen = it }
            },
            crypto,
            loggerFactory,
        )
        var isWaiting = false
        try {
            val message2 = step("message_1") {
                responder.processMessage1(message1)
                responder.createMessage2()
            }
            pending.await(session, responder)
            isWaiting = true
            log.debug { "Sent message_2 for C_R ${chosen?.bytes?.toHex()} to $peer" }
            return EdhocOverCoap.messageResponse(message2)
        } catch (e: EdhocException) {
            log.debug { "Rejected message_1 from $peer: ${e.message}" }
            return errorResponse(e)
        } finally {
            if (!isWaiting) {
                // A failed step has aborted already; this wipes Y and PRK_3e2m when cancellation came after it.
                responder.abort("The session did not start")
                withContext(NonCancellable) { pending.release(session) }
            }
        }
    }

    private suspend fun continueSession(responderId: ConnectionIdentifier, message: ByteArray, peer: Endpoint): CoapResponse {
        val taken = pending.take(responderId, peer)
        if (taken == null) {
            // A client that sent message_3 before takes this answer as "it arrived": it is true only afterwards.
            pending.awaitCompletion(responderId, peer)
            return EdhocOverCoap.errorResponse(UNKNOWN_SESSION.encode())
        }
        try {
            if (isErrorMessage(message)) {
                // The client gave up (RFC 9528 §6); error messages are never answered with another one.
                taken.responder.abort("The client aborted the session")
                log.debug { "The client $peer aborted session ${responderId.bytes.toHex()}" }
                return EdhocOverCoap.completedResponse()
            }
            val (_, message4) = establish(taken.responder, processMessage3(taken.responder, message))
            return message4?.let(EdhocOverCoap::messageResponse) ?: EdhocOverCoap.completedResponse()
        } catch (e: EdhocException) {
            log.debug { "Rejected message_3 from $peer: ${e.message}" }
            return errorResponse(e)
        } finally {
            withContext(NonCancellable) { pending.release(taken.session) }
        }
    }

    private suspend fun processMessage3(responder: EdhocResponder, message3: ByteArray): EdhocSession =
        step("message_3") { responder.processMessage3(message3) }

    /**
     * Runs steps of a responder, which abort it when they fail. A cancellation that is not this handler's came out of
     * something of the application, such as a credential resolver whose own `withTimeout` expired: a failure of this
     * server, which is answered, while a cancellation would end the handler without a word.
     */
    private suspend inline fun <T> step(what: String, block: () -> T): T = try {
        block()
    } catch (e: CancellationException) {
        if (!currentCoroutineContext().isActive) throw e
        log.warn(e) { "Processing $what failed: something it called was cancelled" }
        throw EdhocServerFailure("Processing $what failed: ${e.message}", e)
    }

    /**
     * Turns the completed [session] into its OSCORE context in [contexts], with message_4 when [sendMessage4] is
     * set, and tells [listener]: all or nothing. message_4 comes first, so that once the context is in place only
     * the listener is left to fail. On any failure or cancellation the context is removed again if it may have
     * been added, [responder] is aborted (wiping PRK_4e3m), [session] is destroyed (PRK_out, PRK_exporter), and
     * a failure that is not EDHOC's becomes an [EdhocServerFailure], answered with a 5.00. On success PRK_4e3m is wiped
     * as well, and the session's keys unless [keepsSessionKeys] is set (RFC 9528 §9.8).
     */
    private suspend fun establish(responder: EdhocResponder, session: EdhocSession): Pair<SecurityContext, ByteArray?> {
        // The context that may be in the repository: set before addIfAbsent, which may throw or be cancelled
        // after adding it. Removing it is safe either way, since remove takes out only this very context.
        var mayBeAdded: SecurityContext? = null
        try {
            val message4 = if (sendMessage4) responder.createMessage4() else null
            val context = session.oscoreContext(crypto, sequenceStore ?: EphemeralSequenceNumberStore())
            mayBeAdded = context
            if (!contexts.addIfAbsent(context)) {
                // Another writer of the repository took this Recipient ID after allocate() found it free, whose
                // context stays (RFC 9668 §4.1.2), or a bounded repository has no room. This session ends.
                mayBeAdded = null
                log.warn { "Context $context not added: its Recipient ID is in use, or the repository is full" }
                throw EdhocException(EdhocError.unspecified(IDENTIFIER_IN_USE))
            }
            log.info { "EDHOC session established: $context, suite ${session.cipherSuite.value}" }
            responder.complete()
            onSession(session)
            listener.onEstablished(session, context)
            // RFC 9528 §9.8: the context has its own keys.
            if (!keepsSessionKeys) session.destroy()
            return context to message4
        } catch (e: Throwable) {
            mayBeAdded?.let { withContext(NonCancellable) { removeAfterFailure(it) } }
            responder.abort(NOT_ESTABLISHED)
            session.destroy()
            throw when {
                e is EdhocException || (e is CancellationException && !currentCoroutineContext().isActive) -> e
                else -> {
                    val failure = e.asException()
                    log.warn(failure) { "Session ${session.responderConnectionIdentifier} failed after message_3" }
                    EdhocServerFailure("$NOT_ESTABLISHED: ${failure.message}", failure)
                }
            }
        }
    }

    private suspend fun removeAfterFailure(context: SecurityContext) {
        try {
            contexts.remove(context)
        } catch (thrown: Throwable) {
            log.warn(thrown.asException()) { "Context $context of a failed session could not be removed" }
        }
    }

    private fun errorResponse(e: EdhocException): CoapResponse =
        EdhocOverCoap.errorResponse(
            e.errorMessage ?: EdhocError.unspecified(EdhocServerFailure.DIAGNOSTIC).encode(),
            isServerError = e is EdhocServerFailure,
        )

    /** A C_R that is [free][reserve]: from the provider of [config], or random and as short as possible. */
    private suspend fun allocate(
        session: PendingSessions.Session,
        backend: CryptoBackend,
        initiatorId: ConnectionIdentifier?,
    ): ConnectionIdentifier {
        val provider = config.connectionIdentifiers
        if (provider !== ConnectionIdentifierProvider.Random) {
            repeat(MAX_ATTEMPTS) {
                val candidate = provider.choose(backend, initiatorId)
                if (reserve(session, candidate, initiatorId)) return candidate
            }
        } else {
            for (length in 1..MAX_IDENTIFIER_LENGTH) {
                repeat(ATTEMPTS_PER_LENGTH) {
                    val candidate = ConnectionIdentifier(backend.randomBytes(length))
                    if (reserve(session, candidate, initiatorId)) return candidate
                }
            }
        }
        throw EdhocException(EdhocError.unspecified("No free connection identifier"))
    }

    /**
     * RFC 9668 §4.1.2: a C_R that is not C_I, not reserved by another session and not the Recipient ID of a
     * context. The reservation comes first and the repository is asked outside the lock: a session keeps its
     * C_R reserved until its context is in [contexts], so no context of this server can appear under a C_R
     * between the two steps.
     */
    private suspend fun reserve(
        session: PendingSessions.Session,
        candidate: ConnectionIdentifier,
        initiatorId: ConnectionIdentifier?,
    ): Boolean {
        if (candidate == initiatorId || !pending.reserve(session, candidate)) return false
        if (contexts.find(candidate.bytes, null) == null) return true
        pending.unreserve(session)
        return false
    }

    private companion object {
        const val DEFAULT_MAX_REQUEST_BODY_SIZE = 32 * 1024
        const val MAX_IDENTIFIER_LENGTH = 7
        const val ATTEMPTS_PER_LENGTH = 8

        /** How often a provider of the application is asked for a C_R that is free. */
        const val MAX_ATTEMPTS = 16
        const val MESSAGE_4_REQUIRED = "This EDHOC profile requires message_4"
        const val IDENTIFIER_IN_USE = "Connection identifier in use"
        const val NOT_ESTABLISHED = "The OSCORE context was not established"

        /** Also the answer to a continuation from a peer other than the session's (RFC 9528 §9.7). */
        val UNKNOWN_SESSION = EdhocError.unspecified("No EDHOC session for C_R")
        val MESSAGE_3_TOO_LARGE = EdhocError.unspecified("message_3 too large")
        val TOO_MANY_SESSIONS = EdhocError.unspecified("Too many pending EDHOC sessions")

        /** An EDHOC error message starts with an integer ERR_CODE; message_3 is a byte string. */
        fun isErrorMessage(message: ByteArray): Boolean =
            try {
                CborReader(message).peekType().let { it == CborType.UNSIGNED || it == CborType.NEGATIVE }
            } catch (_: Exception) {
                false
            }
    }
}
