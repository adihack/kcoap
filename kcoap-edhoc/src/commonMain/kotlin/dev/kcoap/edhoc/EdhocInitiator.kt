package dev.kcoap.edhoc

import dev.kcoap.common.KcoapException
import dev.kcoap.common.asException
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.log.LogTags
import dev.kcoap.log.Logger
import dev.kcoap.log.LoggerFactory
import kotlin.coroutines.cancellation.CancellationException

/**
 * The EDHOC Initiator (RFC 9528 §5), as a sans-IO state machine: it takes and returns message bytes and
 * leaves transport, correlation and deduplication (RFC 9528 §3.4, §7) to the caller.
 *
 * ```
 * val initiator = EdhocInitiator(config, crypto)
 * val reply = transport.exchange(initiator.createMessage1())
 * initiator.processMessage2(reply)                 // throws EdhocException
 * val (message3, session) = initiator.createMessage3()
 * transport.send(message3)                         // session: PRK_out, exporter, peer credential
 * initiator.processMessage4(transport.receive())  // only if the application profile uses message_4
 * ```
 *
 * Only the configured suites that [crypto] runs for the method are offered ([CipherSuite.isSupportedBy]),
 * and SUITES_I is a prefix of those suites. The configuration asks the backend once, in the first
 * [createMessage1] or in [EdhocInitiatorConfig.supportedBy], which makes the same choice up front, and
 * remembers the answers for the sessions after it.
 *
 * Every failure is an [EdhocException]; its [EdhocException.errorMessage], when not null, is the error
 * message to send to the Responder, and the state machine is then [EdhocPhase.ABORTED]. One exception
 * is cipher suite negotiation (RFC 9528 §6.3): when the Responder answers message_1 with error code 2 and
 * names a suite this Initiator prefers and runs, [processMessage2] throws an [EdhocPeerErrorException]
 * whose [EdhocPeerErrorException.retryWith] is that suite, and the Initiator is back at [EdhocPhase.START],
 * so [createMessage1] can be called again:
 *
 * ```
 * try {
 *     initiator.processMessage2(reply)
 * } catch (e: EdhocPeerErrorException) {
 *     if (e.retryWith == null) throw e
 *     reply = transport.exchange(initiator.createMessage1())   // SUITES_I now ends with e.retryWith
 * }
 * ```
 *
 * The four steps list [KcoapException], the root of [EdhocException], and `CancellationException` in `@Throws`,
 * so on Apple platforms Swift catches an EDHOC failure as an `NSError`, with the Kotlin exception in its
 * `userInfo` under `"KotlinException"`; a call out of order is a mistake of the caller and is not listed.
 *
 * Calling a method out of order throws [IllegalStateException] and leaves the state unchanged. Instances
 * are not thread-safe; drive one from a single coroutine at a time.
 */
public class EdhocInitiator(
    private val config: EdhocInitiatorConfig,
    private val crypto: CryptoBackend,
    loggerFactory: LoggerFactory = LoggerFactory.Global,
) {
    private val log = loggerFactory.logger(LogTags.EDHOC).with("role" to "initiator")

    /** Test hook for the intermediate values of RFC 9529; never set in production. */
    internal var intermediateValues: IntermediateValues? = null

    private var state: State = State.Start(config.initialCipherSuite ?: config.cipherSuites.first(), runnable = null)

    /** Where the handshake stands. */
    public val phase: EdhocPhase get() = state.phase

    /**
     * The suite selected for the current or next message_1. Until the first [createMessage1] asks the
     * crypto backend, this is the configured choice; that call replaces a default the backend cannot run
     * with the most preferred suite it can.
     */
    public val cipherSuite: CipherSuite get() = state.suite

    /** The authenticated Responder credential, once message_2 has been verified. */
    public val peerCredential: AuthenticationCredential?
        get() = when (val current = state) {
            is State.VerifiedMessage2 -> current.peerCredential
            else -> session?.peerCredential
        }

    /**
     * C_R, once message_2 has been decrypted, also when it then failed: an error message in reply is addressed with it
     * (RFC 9528 Appendix A.2.1). Null while it is unknown, which includes a message_2 that does not decode. Until
     * message_2 is verified, nothing but the sender's word says that it is the Responder's.
     */
    public var peerConnectionIdentifier: ConnectionIdentifier? = null
        private set

    /** The session, once message_3 has been created. */
    public val session: EdhocSession?
        get() = when (val current = state) {
            is State.Completed -> current.session
            is State.Finished -> current.session
            is State.Persisted -> current.session
            else -> null
        }

    /** Why the state machine aborted, or null. */
    public val failure: EdhocException? get() = (state as? State.Aborted)?.failure

    /**
     * Composes message_1 (RFC 9528 §5.2.2): SUITES_I up to the selected suite, a fresh ephemeral key pair,
     * and C_I. SUITES_I holds only suites the crypto backend runs for the method, which the configuration
     * knows after asking the backend once; the first call fails with an [EdhocException] naming what is
     * missing when no suite with a credential, or not the configured initial suite, is among them.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun createMessage1(): ByteArray {
        val start = expect<State.Start>("createMessage1")
        peerConnectionIdentifier = null
        return step("message_1", isReply = false) {
            val (suite, runnable) = start.runnable?.let { start.suite to it } ?: firstSelection()
            val suites = runnable.take(runnable.indexOf(suite) + 1).map { it.value }
            val keySchedule = KeySchedule(suite, crypto)
            val exchange = EphemeralKeyExchange.forSuite(suite, crypto, config.ephemeralKeys, log)
            val share = exchange.initiatorShare()
            var isWaiting = false
            try {
                val connectionIdentifier = config.connectionIdentifiers.choose(crypto, null)
                val ead = config.eadHandler.produce(EdhocMessage.MESSAGE_1)
                val message1 = Message1(config.method.value, suites, share.gX, connectionIdentifier, ead).encode()
                val hashMessage1 = keySchedule.hash(message1)
                record("G_X", share.gX)
                record("H(message_1)", hashMessage1)
                log.debug {
                    "message_1: method ${config.method.value}, SUITES_I $suites, C_I $connectionIdentifier, " +
                        "EAD_1 ${ead.describe()}"
                }
                log.trace { "message_1 ${log.payload(message1)}" }
                state = State.WaitingForMessage2(
                    suite, runnable, keySchedule, exchange, share, connectionIdentifier, hashMessage1,
                )
                isWaiting = true
                message1
            } finally {
                // Until the WaitingForMessage2 state holds it, X is this step's to destroy (RFC 9528 §9.8).
                if (!isWaiting) share.privateKey.release(log)
            }
        }
    }

    /**
     * The suites the crypto backend runs for the method, which the configuration asks once per backend, and
     * the suite the first message_1 selects.
     */
    private suspend fun firstSelection(): Pair<CipherSuite, List<CipherSuite>> {
        val runnable = config.runnableSuites(crypto)
        if (runnable.hasDropped) log.debug { "Not offered on this crypto backend: ${runnable.describeDropped()}" }
        config.problemWith(runnable)?.let { throw EdhocException.unspecified(it) }
        return (config.initialCipherSuite ?: runnable.suites.first()) to runnable.suites
    }

    /**
     * Processes message_2 (RFC 9528 §5.3.3): decrypts PLAINTEXT_2, hands EAD_2 to the [EadHandler], resolves
     * ID_CRED_R through the [CredentialResolver] and verifies Signature_or_MAC_2. A C_R equal to C_I fails with error
     * code 1 (RFC 9668 §4.1.3), as the two become the Sender IDs of an OSCORE context. So does a Responder that
     * authenticates with the key of one of this side's own credentials, however trusted that is: it may be this very
     * endpoint, whose messages somebody sends back to it (RFC 9528 §9.2).
     *
     * An error message in reply to message_1 throws [EdhocPeerErrorException]. With error code 2 and a
     * SUITES_R naming a suite this Initiator prefers and runs, its [EdhocPeerErrorException.retryWith] is
     * that suite and the Initiator is back at [EdhocPhase.START] (RFC 9528 §6.3.1); otherwise the session
     * is aborted.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun processMessage2(message2: ByteArray) {
        val waiting = expect<State.WaitingForMessage2>("processMessage2")
        log.trace { "message_2 ${log.payload(message2)}" }
        if (MessageReader.startsWithInteger(message2)) retryOrAbort(waiting, Handshake.peerError(message2))
        step("message_2") { secrets ->
            val keySchedule = waiting.keySchedule
            val content = SingleByteStringMessage.decode(message2, "message_2")
            val gYLength = waiting.suite.keyExchange.responderShareLength
            if (content.size <= gYLength) throw EdhocException.malformed("message_2: G_Y_CIPHERTEXT_2 too short")
            val gY = content.copyOfRange(0, gYLength)
            val ciphertext2 = content.copyOfRange(gYLength, content.size)

            val gXY = secrets.hold(waiting.exchange.complete(waiting.share.privateKey, gY))
            val th2 = keySchedule.th2(gY, waiting.hashMessage1)
            val prk2e = secrets.hold(keySchedule.prk2e(th2, gXY))
            val keystream2 = secrets.hold(keySchedule.keystream2(prk2e, th2, ciphertext2.size))
            val plaintext2 = Handshake.xor(ciphertext2, keystream2)
            record("G_Y", gY)
            record("G_XY", gXY)
            record("TH_2", th2)
            record("PRK_2e", prk2e)
            record("KEYSTREAM_2", keystream2)
            record("PLAINTEXT_2", plaintext2)

            val received = AuthenticatedPlaintext.decode(plaintext2, withConnectionIdentifier = true, "PLAINTEXT_2")
            record("Signature_or_MAC_2", received.signatureOrMac)
            val responderId = received.connectionIdentifier!!
            peerConnectionIdentifier = responderId
            // RFC 9668 §4.1.3. Both sides would get the same OSCORE Sender ID, and with it the same nonces.
            if (responderId == waiting.connectionIdentifier) throw EdhocException.unspecified("C_R must differ from C_I")
            config.eadHandler.receive(EdhocMessage.MESSAGE_2, received.ead)
            val verified = verifyMessage2(waiting, received, th2, prk2e, secrets)
            if (config.credentials.any { it.credential.publicKey.contentEquals(verified.credential.publicKey) }) {
                throw EdhocException.authenticationFailed("The Responder has the key of a credential of this side")
            }
            val th3 = keySchedule.nextTranscriptHash(th2, plaintext2, verified.credential.encoded)
            record("PRK_3e2m", verified.prk)
            record("MAC_2", verified.mac)
            record("TH_3", th3)
            log.debug {
                "message_2 verified: C_R $responderId, " +
                    "ID_CRED_R ${received.credentialIdentifier}, EAD_2 ${received.ead.describe()}"
            }
            waiting.share.privateKey.release(log)
            state = State.VerifiedMessage2(waiting, gY, received, verified.credential, verified.prk.copyOf(), th3)
        }
    }

    /** Steps 5 and 6 of RFC 9528 §5.3.3: obtain CRED_R and verify Signature_or_MAC_2. */
    private suspend fun verifyMessage2(
        waiting: State.WaitingForMessage2,
        received: AuthenticatedPlaintext,
        th2: ByteArray,
        prk2e: ByteArray,
        secrets: StepSecrets,
    ): VerifiedPeer {
        val suite = waiting.suite
        val keySchedule = waiting.keySchedule
        val kind = config.method.responderAuthentication
        val authenticator = SignatureOrMac(keySchedule, crypto)
        if (received.signatureOrMac.size != authenticator.expectedLength(kind)) {
            throw EdhocException.unspecified("Signature_or_MAC_2 has the wrong length")
        }
        val candidates = Handshake.resolvePeer(config.credentialResolver, received.credentialIdentifier, kind, suite)
        // PRK_3e2m = EDHOC_Extract( SALT_3e2m, G_RX ) when the Responder uses static DH (RFC 9528 §4.1.1.2).
        val salt3e2m =
            if (kind == AuthenticationKind.STATIC_DH) secrets.hold(keySchedule.salt3e2m(prk2e, th2)) else null
        return authenticator.firstVerified(
            "Signature_or_MAC_2",
            candidates,
            kind,
            received.signatureOrMac,
            prkFor = { candidate ->
                if (salt3e2m == null) {
                    secrets.hold(prk2e.copyOf())
                } else {
                    val gRX = secrets.hold(waiting.exchange.staticAgreement(waiting.share.privateKey, candidate.publicKey))
                    record("SALT_3e2m", salt3e2m)
                    record("G_RX", gRX)
                    secrets.hold(keySchedule.extract(salt3e2m, gRX))
                }
            },
            inputFor = { candidate ->
                AuthenticationInput(
                    KeySchedule.MAC_2, received.connectionIdentifier, received.credentialIdentifier, th2, candidate,
                    received.ead,
                )
            },
        )
    }

    /**
     * Composes message_3 (RFC 9528 §5.4.2) and completes the session, which comes with it; [session]
     * returns the same session afterwards.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun createMessage3(): Message3 {
        val verified = expect<State.VerifiedMessage2>("createMessage3")
        return step("message_3") { secrets ->
            val suite = verified.suite
            val keySchedule = verified.keySchedule
            val own = config.credentialFor(suite)
                ?: throw EdhocException.unspecified("No credential for cipher suite ${suite.value}")
            val kind = config.method.initiatorAuthentication
            val th3 = verified.th3
            // PRK_4e3m = EDHOC_Extract( SALT_4e3m, G_IY ) when the Initiator uses static DH (RFC 9528 §4.1.1.3).
            val prk4e3m = if (kind == AuthenticationKind.STATIC_DH) {
                val salt4e3m = secrets.hold(keySchedule.salt4e3m(verified.prk3e2m, th3))
                val gIY = secrets.hold(verified.exchange.staticAgreementWithShare(own.privateKey, verified.gY))
                record("SALT_4e3m", salt4e3m)
                record("G_IY", gIY)
                secrets.hold(keySchedule.extract(salt4e3m, gIY))
            } else {
                verified.prk3e2m
            }
            val ead = config.eadHandler.produce(EdhocMessage.MESSAGE_3)
            val authenticator = SignatureOrMac(keySchedule, crypto)
            val input = AuthenticationInput(KeySchedule.MAC_3, null, own.identifier, th3, own.credential, ead)
            val mac3 = authenticator.mac(prk4e3m, input, kind)
            val signatureOrMac3 = authenticator.create(mac3, input, kind, own.privateKey)
            val plaintext3 = AuthenticatedPlaintext(null, own.identifier, signatureOrMac3, ead).encode()
            val k3 = secrets.hold(keySchedule.k3(verified.prk3e2m, th3))
            val iv3 = secrets.hold(keySchedule.iv3(verified.prk3e2m, th3))
            val ciphertext3 = Handshake.encrypt(crypto, suite, k3, iv3, plaintext3, Handshake.encrypt0Aad(th3))
            val message3 = SingleByteStringMessage.encode(ciphertext3)
            val th4 = keySchedule.nextTranscriptHash(th3, plaintext3, own.credential.encoded)
            val prkOut = secrets.hold(keySchedule.prkOut(prk4e3m, th4))
            val prkExporter = secrets.hold(keySchedule.prkExporter(prkOut))
            record("PRK_4e3m", prk4e3m)
            record("MAC_3", mac3)
            record("Signature_or_MAC_3", signatureOrMac3)
            record("PLAINTEXT_3", plaintext3)
            record("K_3", k3)
            record("IV_3", iv3)
            record("TH_4", th4)
            record("PRK_out", prkOut)
            record("PRK_exporter", prkExporter)
            val session = EdhocSession(
                EdhocRole.INITIATOR, config.method, suite, verified.initiatorConnectionIdentifier,
                verified.responderConnectionIdentifier, verified.peerIdentifier, verified.peerCredential,
                prkOut, prkExporter, crypto,
            )
            log.debug { "message_3: ID_CRED_I ${own.identifier}, EAD_3 ${ead.describe()}; session completed" }
            log.trace { "message_3 ${log.payload(message3)}" }
            state = State.Completed(session, keySchedule, prk4e3m.copyOf(), th4)
            verified.destroy(log)
            Message3(message3, session)
        }
    }

    /**
     * Processes message_4 (RFC 9528 §5.5.3), which confirms that the Responder derived the same PRK_out.
     * Only valid after [createMessage3], and only in application profiles that use message_4.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun processMessage4(message4: ByteArray) {
        val completed = expect<State.Completed>("processMessage4")
        step("message_4") { secrets ->
            log.trace { "message_4 ${log.payload(message4)}" }
            if (MessageReader.startsWithInteger(message4)) throw EdhocPeerErrorException(Handshake.peerError(message4))
            val ciphertext4 = SingleByteStringMessage.decode(message4, "message_4")
            val keySchedule = completed.keySchedule
            val k4 = secrets.hold(keySchedule.k4(completed.prk4e3m, completed.th4))
            val iv4 = secrets.hold(keySchedule.iv4(completed.prk4e3m, completed.th4))
            record("K_4", k4)
            record("IV_4", iv4)
            val aad4 = Handshake.encrypt0Aad(completed.th4)
            val plaintext4 = Handshake.decrypt(crypto, keySchedule.suite, k4, iv4, ciphertext4, aad4, "message_4")
            val ead = Plaintext4.decode(plaintext4)
            config.eadHandler.receive(EdhocMessage.MESSAGE_4, ead)
            log.debug { "message_4 verified: EAD_4 ${ead.describe()}" }
            completed.destroy(log)
            state = State.Persisted(completed.session)
        }
    }

    /**
     * Ends a session whose application profile has no message_4: wipes PRK_4e3m, which only message_4 needs (RFC 9528
     * §9.8). [session] stays usable and [phase] [EdhocPhase.COMPLETED]; [processMessage4] is not allowed afterwards. It does
     * nothing in any other phase. [EdhocSession.destroy] wipes the session's own keys.
     */
    public fun complete() {
        val completed = state as? State.Completed ?: return
        completed.destroy(log)
        state = State.Finished(completed.session)
    }

    /**
     * Aborts the session on the application's initiative, for example when ID_CRED_R or EAD_2 is not
     * acceptable after all. Returns the error message to send (code 1 with [diagnostic]) if a received
     * message_2 is waiting for an answer, otherwise null.
     */
    public fun abort(diagnostic: String): ByteArray? {
        val answersMessage2 = state is State.VerifiedMessage2
        if (state !is State.Aborted) abortWith(EdhocException.unspecified(diagnostic))
        return if (answersMessage2) EdhocError.unspecified(diagnostic).encode() else null
    }

    /**
     * An error message in reply to message_1. RFC 9528 §6.3.1: on error code 2, retry with the most
     * preferred suite in SUITES_R that this Initiator runs, unless that is the suite just rejected; abort
     * otherwise.
     */
    private fun retryOrAbort(waiting: State.WaitingForMessage2, error: EdhocError): Nothing {
        val suitesR = error.cipherSuites
        val next = suitesR?.let { offered -> waiting.runnable.firstOrNull { it.value in offered } }
        if (next != null && next != waiting.suite) {
            log.debug { "Responder supports $suitesR; selecting suite ${next.value} for the next message_1" }
            waiting.destroy(log)
            state = State.Start(next, waiting.runnable)
            throw EdhocPeerErrorException(error, retryWith = next)
        }
        val failure = EdhocPeerErrorException(error)
        abortWith(failure)
        throw failure
    }

    private inline fun <reified T : State> expect(operation: String): T =
        state as? T ?: throw IllegalStateException("$operation is not allowed in phase $phase")

    /**
     * Runs one protocol step; any failure aborts the session and surfaces as an [EdhocException]. A missing
     * algorithm is this side's failure, and the diagnostic says so instead of blaming the peer's input. The secrets
     * the step holds are wiped however it ends.
     */
    private inline fun <R> step(what: String, isReply: Boolean = true, block: (StepSecrets) -> R): R {
        val secrets = StepSecrets()
        return try {
            abortingOnFailure(what, isReply) { block(secrets) }
        } finally {
            secrets.wipe()
        }
    }

    private inline fun <R> abortingOnFailure(what: String, isReply: Boolean, block: () -> R): R = try {
        block()
    } catch (e: EdhocException) {
        if (!isReply) e.isReply = false
        abortWith(e)
        throw e
    } catch (e: CancellationException) {
        abortWith(EdhocException.unspecified("Cancelled while processing $what", e))
        throw e
    } catch (e: UnsupportedAlgorithmException) {
        val failure = EdhocException.unavailable(e.algorithm, e).also { it.isReply = isReply }
        abortWith(failure)
        throw failure
    } catch (thrown: Throwable) {
        val e = thrown.asException()
        val failure = EdhocException.unspecified("Processing $what failed", e).also { it.isReply = isReply }
        abortWith(failure)
        log.warn(e) { "$what failed" }
        throw failure
    }

    /** Moves to [EdhocPhase.ABORTED], also if destroying the secrets of the current state fails. */
    private fun abortWith(failure: EdhocException) {
        val previous = state
        try {
            previous.destroy(log)
        } finally {
            state = State.Aborted(failure, previous.suite)
        }
    }

    private fun record(name: String, value: ByteArray) {
        intermediateValues?.record(name, value.copyOf())
    }

    private sealed class State(val phase: EdhocPhase, val suite: CipherSuite) {
        /**
         * Overwrites the secrets this state holds, then releases its keys; [log] reports a key handle whose
         * release fails, which never stops the rest.
         */
        open fun destroy(log: Logger) {}

        /**
         * Ready for message_1. [runnable] is null until the crypto backend has been asked which suites it
         * runs; until then [suite] is only the configured choice.
         */
        class Start(suite: CipherSuite, val runnable: List<CipherSuite>?) : State(EdhocPhase.START, suite)

        class WaitingForMessage2(
            suite: CipherSuite,
            /** The suites SUITES_I was taken from, which a retry chooses from (RFC 9528 §6.3.1). */
            val runnable: List<CipherSuite>,
            val keySchedule: KeySchedule,
            val exchange: EphemeralKeyExchange,
            val share: InitiatorShare,
            val connectionIdentifier: ConnectionIdentifier,
            val hashMessage1: ByteArray,
        ) : State(EdhocPhase.WAIT_M2, suite) {
            override fun destroy(log: Logger) = share.privateKey.release(log)
        }

        class VerifiedMessage2(
            previous: WaitingForMessage2,
            val gY: ByteArray,
            plaintext2: AuthenticatedPlaintext,
            val peerCredential: AuthenticationCredential,
            val prk3e2m: ByteArray,
            val th3: ByteArray,
        ) : State(EdhocPhase.VERIFIED_M2, previous.suite) {
            val keySchedule: KeySchedule = previous.keySchedule
            val exchange: EphemeralKeyExchange = previous.exchange
            val initiatorConnectionIdentifier: ConnectionIdentifier = previous.connectionIdentifier
            val responderConnectionIdentifier: ConnectionIdentifier = plaintext2.connectionIdentifier!!
            val peerIdentifier: CredentialIdentifier = plaintext2.credentialIdentifier

            override fun destroy(log: Logger) = wipeAll(prk3e2m)
        }

        class Completed(
            val session: EdhocSession,
            val keySchedule: KeySchedule,
            val prk4e3m: ByteArray,
            val th4: ByteArray,
        ) : State(EdhocPhase.COMPLETED, session.cipherSuite) {
            override fun destroy(log: Logger) = wipeAll(prk4e3m)
        }

        /** [Completed] without the key for message_4. */
        class Finished(val session: EdhocSession) : State(EdhocPhase.COMPLETED, session.cipherSuite)

        class Persisted(val session: EdhocSession) : State(EdhocPhase.PERSISTED, session.cipherSuite)

        class Aborted(val failure: EdhocException, suite: CipherSuite) : State(EdhocPhase.ABORTED, suite)
    }
}
