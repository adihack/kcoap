package dev.kcoap.edhoc

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborInt
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborText
import dev.kcoap.common.toHex
import dev.kcoap.cose.CoseHeader
import dev.kcoap.cose.CoseHeaders
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CoseSign1
import dev.kcoap.cose.Cwt
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.cose.CwtIssuer
import dev.kcoap.cose.CwtRefusal
import dev.kcoap.cose.CwtValidation
import dev.kcoap.cose.CwtValidator
import dev.kcoap.cose.ExpectedSubject
import dev.kcoap.cose.MacAlgorithm
import dev.kcoap.cose.TrustedIssuers
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

/**
 * EDHOC between peers that know each other only by an issuer of CBOR Web Tokens they both trust (RFC 9528 §3.5.2,
 * §3.5.3, `kcwt` and `kid`), with real tokens and [TrustedIssuers] on both sides.
 */
class CwtHandshakeTest {
    private val backend = DefaultCryptoBackend()
    private val now = Instant.parse("2026-12-25T02:00:00Z")
    private val clock = object : Clock {
        override fun now(): Instant = this@CwtHandshakeTest.now
    }

    /** Issues the tokens of one fleet. */
    private class Issuer(val crypto: CryptoBackend, val keys: KeyPair, val now: Instant) {
        fun claims(
            subject: String,
            audience: String,
            key: CoseKey?,
            expirationTime: Instant? = now + 1.days,
            issuer: String? = NAME,
        ) = CwtClaimsSet(subject, key, issuer, listOf(audience), expirationTime, issuedAt = now)

        suspend fun sign(claims: CwtClaimsSet): ByteArray = Cwt.sign(claims, keys.privateKey, crypto).encode()

        fun trusted() = CwtIssuer(NAME, Fixtures.coseKey(keys.privateKey.type, keys.publicKey))
    }

    private suspend fun issuer(crypto: CryptoBackend = backend, type: KeyType = KeyType.P256) =
        Issuer(crypto, crypto.generateKeyPair(type), now)

    /** A peer whose token is for [audience], sent as `kcwt` or, with [byReference], named by the `kid` of its key. */
    private suspend fun Issuer.peer(
        name: String,
        audience: String,
        kind: AuthenticationKind = AuthenticationKind.SIGNATURE,
        keyType: KeyType = KeyType.P256,
        byReference: Boolean = false,
    ): LocalCredential {
        val pair = crypto.generateKeyPair(keyType)
        val kid = name.encodeToByteArray()
        val token = sign(claims(name, audience, Fixtures.coseKey(keyType, pair.publicKey, kid)))
        return local(token, pair, kind, if (byReference) CredentialIdentifier.KeyId(kid) else null)
    }

    private fun local(
        token: ByteArray,
        pair: KeyPair,
        kind: AuthenticationKind = AuthenticationKind.SIGNATURE,
        identifier: CredentialIdentifier? = null,
    ): LocalCredential {
        val credential = AuthenticationCredential.cwt(token)
        return LocalCredential(credential, identifier ?: CredentialIdentifier.Kcwt(token), pair.privateKey, kind)
    }

    /** What [audience] trusts: the tokens of this issuer about [subject]. */
    private fun Issuer.validator(audience: String, subject: String): CwtValidator =
        TrustedIssuers(crypto, listOf(trusted()), audience, ExpectedSubject.named(subject), clock)

    private fun trusting(validator: CwtValidator, known: List<ByteArray> = emptyList()) =
        TrustedCredentials(backend, emptyList(), cwtValidator = validator, knownCwts = known)

    private fun configs(
        method: EdhocMethod,
        suite: CipherSuite,
        initiator: LocalCredential,
        responder: LocalCredential,
        trustOfInitiator: CredentialResolver,
        trustOfResponder: CredentialResolver,
    ): Pair<EdhocInitiatorConfig, EdhocResponderConfig> = Pair(
        EdhocInitiatorConfig(method, listOf(suite), listOf(initiator), trustOfInitiator),
        EdhocResponderConfig(setOf(method), listOf(suite), listOf(responder), trustOfResponder),
    )

    /** With signatures and with static Diffie-Hellman keys, on every curve, by value and by reference. */
    @Test
    fun peersOfOneIssuerAuthenticateEachOther() = runTest {
        val issuer = issuer()
        var handshakes = 0
        for (method in EdhocMethod.entries) {
            val runnable = Fixtures.registeredSuitesRunBy(backend, method)
            for (suite in listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_2, CipherSuite.SUITE_24)) {
                if (suite !in runnable) continue
                for (byReference in listOf(false, true)) {
                    val label = "$method, suite ${suite.value}, by reference: $byReference"
                    val device = issuer.peer(
                        DEVICE, GATEWAY, method.initiatorAuthentication,
                        Fixtures.keyTypeFor(method.initiatorAuthentication, suite), byReference,
                    )
                    val gateway = issuer.peer(
                        GATEWAY, DEVICE, method.responderAuthentication,
                        Fixtures.keyTypeFor(method.responderAuthentication, suite), byReference,
                    )
                    val known = listOf(device, gateway).filter { byReference }.map { it.credential.encoded }
                    // The device knows the gateway by its name, and the gateway the device.
                    val done = Fixtures.handshake(
                        backend,
                        configs(
                            method, suite, device, gateway,
                            trusting(issuer.validator(DEVICE, GATEWAY), known.drop(1)),
                            trusting(issuer.validator(GATEWAY, DEVICE), known.take(1)),
                        ),
                    )
                    assertContentEquals(done.initiatorSession.prkOut(), done.responderSession.prkOut(), label)
                    assertEquals(gateway.credential, done.initiatorSession.peerCredential, label)
                    val seen = done.responderSession.peerCredential
                    assertEquals(device.credential, seen, label)
                    assertEquals(DEVICE, seen.verifiedClaims?.subject, label)
                    assertEquals(NAME, seen.verifiedClaims?.issuer, label)
                    handshakes++
                }
            }
        }
        // Suites 2 and 24 need only P-256 and P-384, which every platform has.
        assertTrue(handshakes >= EdhocMethod.entries.size * 2 * 2, "$handshakes handshakes")
    }

    /** A token for every reason to refuse one: what is wrong with it, and what this side's log says. */
    private suspend fun refusedTokens(issuer: Issuer, key: CoseKey): Map<CwtRefusal, Pair<ByteArray, String>> {
        val good = issuer.claims(PEER, OTHER, key)
        val critical = CborMap(
            CborInt(CoseHeader.CRIT) to CborArray(CborInt(99)), CborInt(99) to CborInt(1),
        )
        val large = CwtClaimsSet(
            PEER, key, NAME, listOf(OTHER), now + 1.days,
            otherClaims = CborMap(CborInt(99) to CborBytes(ByteArray(TrustedIssuers.MAX_TOKEN_SIZE))),
        )
        val signed = issuer.sign(good)
        return mapOf(
            CwtRefusal.UNREADABLE to (issuer.sign(large) to "A token of more than"),
            CwtRefusal.UNSUPPORTED to Pair(
                CoseSign1.sign(good.encoded, issuer.keys.privateKey, backend, CoseHeaders(critical)).encode(),
                "is not the issuer's",
            ),
            CwtRefusal.UNTRUSTED to
                (issuer.sign(issuer.claims(PEER, OTHER, key, issuer = "x")) to "an issuer that is not trusted"),
            CwtRefusal.SIGNATURE to
                (signed.copyOf().also { it[it.size - 1] = (it.last() + 1).toByte() } to "is not the issuer's"),
            CwtRefusal.VALIDITY to (issuer.sign(issuer.claims(PEER, OTHER, key, now)) to "expired at"),
            CwtRefusal.AUDIENCE to (issuer.sign(issuer.claims(PEER, "third.example", key)) to "is not for $OTHER"),
            CwtRefusal.SUBJECT to
                (issuer.sign(issuer.claims("mallory.example", OTHER, key)) to "not about the expected subject"),
        )
    }

    /**
     * The peer is always told the same, and this side's log the reason (RFC 9528 §9.7). By `kid` as well, where the
     * token is one that this side knows.
     */
    @Test
    fun aRefusedTokenEndsTheHandshake() = runTest {
        val issuer = issuer()
        val pair = backend.generateKeyPair(KeyType.P256)
        val kid = byteArrayOf(7, 7)
        val cases = refusedTokens(issuer, Fixtures.coseKey(KeyType.P256, pair.publicKey, kid))
        assertEquals(CwtRefusal.entries - CwtRefusal.OTHER, cases.keys.sorted(), "a case for every reason")
        val good = issuer.peer(OTHER, PEER)
        val goodTrust = trusting(issuer.validator(PEER, OTHER))
        for ((reason, case) in cases) {
            val (token, detail) = case
            for (isInitiator in listOf(true, false)) {
                for (byReference in listOf(false, true)) {
                    val by = if (isInitiator) "Responder" else "Initiator"
                    val label = "$reason, refused by the $by, by reference: $byReference"
                    val identifier = if (byReference) CredentialIdentifier.KeyId(kid) else null
                    val peer = local(token, pair, identifier = identifier)
                    val known = if (byReference) listOf(token) else emptyList()
                    val peerTrust = trusting(issuer.validator(OTHER, PEER), known)
                    val failure = refusal(isInitiator, peer, good, peerTrust, goodTrust, label)
                    val message = failure.message!!
                    assertTrue(message.startsWith("CWT not trusted: "), "$label: $message")
                    assertTrue(detail in message, "$label: $message")
                }
            }
        }
    }

    /** The one answer that a side gives to a [peer] it does not trust, whatever the reason. */
    private suspend fun refusal(
        isInitiator: Boolean,
        peer: LocalCredential,
        good: LocalCredential,
        peerTrust: CredentialResolver,
        goodTrust: CredentialResolver,
        label: String,
    ): EdhocException {
        val method = EdhocMethod.SIGNATURE_SIGNATURE
        val configs = if (isInitiator) {
            configs(method, CipherSuite.SUITE_2, peer, good, goodTrust, peerTrust)
        } else {
            configs(method, CipherSuite.SUITE_2, good, peer, peerTrust, goodTrust)
        }
        val initiator = EdhocInitiator(configs.first, backend)
        val responder = EdhocResponder(configs.second, backend)
        responder.processMessage1(initiator.createMessage1())
        val message2 = responder.createMessage2()
        val failure = if (isInitiator) {
            initiator.processMessage2(message2)
            val message3 = initiator.createMessage3().bytes
            assertFailsWith<EdhocException>(label) { responder.processMessage3(message3) }
        } else {
            assertFailsWith<EdhocException>(label) { initiator.processMessage2(message2) }
        }
        val answer = EdhocException.authenticationFailed("any other reason").error
        assertEquals(answer, failure.error, label)
        assertEquals(answer.encode().toHex(), failure.errorMessage!!.toHex(), label)
        assertEquals(EdhocPhase.ABORTED, if (isInitiator) responder.phase else initiator.phase, label)
        assertNull(if (isInitiator) responder.session else initiator.session, label)
        return failure
    }

    /** Whoever saw a token can send it, and does not have the key that its `cnf` claim names (RFC 8747 §1). */
    @Test
    fun aStolenTokenDoesNotAuthenticate() = runTest {
        val issuer = issuer()
        val other = issuer.peer(OTHER, PEER)
        for ((kind, method) in mapOf(
            AuthenticationKind.SIGNATURE to EdhocMethod.SIGNATURE_SIGNATURE,
            AuthenticationKind.STATIC_DH to EdhocMethod.STATIC_DH_STATIC_DH,
        )) {
            val stolen = issuer.peer(PEER, OTHER, kind).credential
            val thief = backend.generateKeyPair(KeyType.P256)
            val peer = local(stolen.encoded, thief, kind)
            val good = if (kind == AuthenticationKind.SIGNATURE) other else issuer.peer(OTHER, PEER, kind)
            val configs = configs(
                method, CipherSuite.SUITE_2, peer, good,
                trusting(issuer.validator(PEER, OTHER)), trusting(issuer.validator(OTHER, PEER)),
            )
            val initiator = EdhocInitiator(configs.first, backend)
            val responder = EdhocResponder(configs.second, backend)
            responder.processMessage1(initiator.createMessage1())
            initiator.processMessage2(responder.createMessage2())
            val message3 = initiator.createMessage3().bytes
            val failure = assertFailsWith<EdhocException> { responder.processMessage3(message3) }
            assertEquals(EdhocException.authenticationFailed("").error, failure.error)
            assertNull(responder.session)
        }
    }

    /**
     * A token whose key is an Ed25519 point of low order: whoever copied it could prove to have that key, since one
     * signature, the point and a zero, verifies under it for every message.
     */
    @Test
    fun aTokenWithAKeyOfLowOrderAuthenticatesNobody() = runTest {
        val issuer = issuer()
        val identity = ByteArray(32).also { it[0] = 1 }
        val token = issuer.sign(issuer.claims(DEVICE, GATEWAY, Fixtures.coseKey(KeyType.ED25519, identity)))
        val trust = trusting(issuer.validator(GATEWAY, DEVICE))
        val refused = assertFailsWith<EdhocException> {
            Handshake.resolvePeer(
                trust, CredentialIdentifier.Kcwt(token), AuthenticationKind.SIGNATURE, CipherSuite.SUITE_0,
            )
        }
        assertEquals("Authentication failed", refused.error.diagnostic)
    }

    /**
     * RFC 9528 §9.2: a session shows that somebody else took part "as long as the Initiator does not have its own
     * identity in the set of Responder identities it is allowed to communicate with". A node that is client and server
     * has it there when it trusts its whole fleet, and somebody on the way can send its messages back to it.
     */
    @Test
    fun rfc9528Section9_2ANodeDoesNotTakeItselfForItsPeer() = runTest {
        val issuer = issuer()
        for (method in listOf(EdhocMethod.SIGNATURE_SIGNATURE, EdhocMethod.STATIC_DH_STATIC_DH)) {
            val node = issuer.peer(DEVICE, FLEET, method.initiatorAuthentication)
            val another = issuer.peer(OTHER, FLEET, method.initiatorAuthentication)
            val fleet = trusting(
                TrustedIssuers(
                    backend, listOf(issuer.trusted()), FLEET,
                    ExpectedSubject { it.subject in setOf(DEVICE, OTHER) }, clock,
                ),
            )
            Fixtures.handshake(backend, configs(method, CipherSuite.SUITE_2, node, another, fleet, fleet))

            val configs = configs(method, CipherSuite.SUITE_2, node, node, fleet, fleet)
            val initiator = EdhocInitiator(configs.first, backend)
            val responder = EdhocResponder(configs.second, backend)
            responder.processMessage1(initiator.createMessage1())
            val message2 = responder.createMessage2()
            val failure = assertFailsWith<EdhocException>("$method") { initiator.processMessage2(message2) }
            assertEquals(EdhocException.authenticationFailed("").error, failure.error)
            assertEquals(EdhocPhase.ABORTED, initiator.phase)
        }
    }

    /** Every device of a fleet has a token of the same issuer, so a device has to look at the name of its gateway. */
    @Test
    fun aDeviceIsNotTheGateway() = runTest {
        val issuer = issuer()
        val device = issuer.peer(DEVICE, GATEWAY)
        val impostor = issuer.peer("other-device.example", GATEWAY)
        val toGateway = issuer.validator(DEVICE, GATEWAY)
        val anyone = trusting(issuer.validator(GATEWAY, DEVICE))
        val byAudience = refusal(false, impostor, device, trusting(toGateway), anyone, "a token for the gateway")
        assertTrue("is not for $DEVICE" in byAudience.message!!, byAudience.message)
        // Where all tokens are for everybody, the name is what is left.
        val confused = issuer.peer("other-device.example", DEVICE)
        val bySubject = refusal(false, confused, device, trusting(toGateway), anyone, "a token of a device")
        assertTrue("not about the expected subject" in bySubject.message!!, bySubject.message)
    }

    /** `ID_CRED_x` has the token with or without the tag of its message; `CRED_x` never has one (RFC 9528 §3.5.2). */
    @Test
    fun rfc9528Section3_5_2ATaggedTokenIsHashedUntagged() = runTest {
        val issuer = issuer()
        val gateway = issuer.peer(GATEWAY, DEVICE)
        val pair = backend.generateKeyPair(KeyType.P256)
        val claims = issuer.claims(DEVICE, GATEWAY, Fixtures.coseKey(KeyType.P256, pair.publicKey))
        val token = issuer.sign(claims)
        assertEquals("d2", token.toHex().take(2))
        val tagged = CborMap(CborInt(CoseHeader.KCWT) to Cbor.decode(token))
        val credential = AuthenticationCredential.cwt(token)
        assertEquals(credential, AuthenticationCredential.cwt(Cwt.untagged(token)))
        assertEquals(credential, AuthenticationCredential.cwt(Cwt.tagged(token)))
        for (identifier in listOf(CredentialIdentifier.Kcwt(token), CredentialIdentifier.Other(tagged))) {
            val device = LocalCredential.signature(credential, identifier, pair.privateKey)
            val done = Fixtures.handshake(
                backend,
                configs(
                    EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_2, device, gateway,
                    trusting(issuer.validator(DEVICE, GATEWAY)), trusting(issuer.validator(GATEWAY, DEVICE)),
                ),
            )
            assertContentEquals(done.initiatorSession.prkOut(), done.responderSession.prkOut())
            assertContentEquals(Cwt.untagged(token), done.responderSession.peerCredential.encoded)
        }
    }

    /** A pinned token is trusted as a pinned certificate is: this side vouches for it, and no issuer. */
    @Test
    fun aPinnedTokenNeedsNoIssuer() = runTest {
        val issuer = issuer()
        val device = issuer.peer(DEVICE, GATEWAY)
        val stranger = issuer().validator("nobody.example", "nobody.example")
        for (validator in listOf(null, stranger)) {
            val pinned = TrustedCredentials(backend, listOf(device.credential), cwtValidator = validator)
            for (identifier in listOf(device.identifier, CredentialIdentifier.KeyId(DEVICE.encodeToByteArray()))) {
                val resolved = pinned.resolve(identifier).single()
                assertEquals(device.credential, resolved)
                assertEquals(DEVICE, resolved.claimsSet?.subject)
                assertNull(resolved.verifiedClaims, "nobody checked them")
            }
        }
        // Also when an issuer vouched for it before, in another session.
        val earlier = trusting(issuer.validator(GATEWAY, DEVICE)).resolve(device.identifier).single()
        assertEquals(DEVICE, earlier.verifiedClaims?.subject)
        assertNull(TrustedCredentials(backend, listOf(earlier)).resolve(device.identifier).single().verifiedClaims)
        // Without either, nothing is trusted, and a validator for certificates changes nothing about it.
        assertEquals(emptyList(), TrustedCredentials(backend, emptyList()).resolve(device.identifier))
        // The bytes count, and not the claims: the same ones, signed again, are another credential.
        val again = issuer.sign(device.credential.claimsSet!!)
        val pinned = TrustedCredentials(backend, listOf(device.credential))
        assertNotEquals(device.credential, AuthenticationCredential.cwt(again))
        assertEquals(emptyList(), pinned.resolve(CredentialIdentifier.Kcwt(again)))
    }

    /** What a peer names by its `kid` is known here, and trusted only if the validator says so. */
    @Test
    fun knownTokensAreValidatedAtEveryUse() = runTest {
        val issuer = issuer()
        val device = issuer.peer(DEVICE, GATEWAY, byReference = true)
        val token = device.credential.encoded
        val validator = issuer.validator(GATEWAY, DEVICE)
        val resolver = trusting(validator, listOf(token))
        assertEquals(DEVICE, resolver.resolve(device.identifier).single().verifiedClaims?.subject)
        val refused = assertFailsWith<EdhocException> {
            trusting(issuer.validator(GATEWAY, "x"), listOf(token)).resolve(device.identifier)
        }
        assertEquals("Authentication failed", refused.error.diagnostic)
        assertEquals(emptyList(), trusting(validator).resolve(device.identifier), "not known")
        assertEquals(emptyList(), resolver.resolve(CredentialIdentifier.KeyId(byteArrayOf(1))), "another kid")
        // The caller's list is copied.
        val mine = token.copyOf()
        val copied = trusting(validator, listOf(mine))
        mine.fill(0)
        assertEquals(1, copied.resolve(device.identifier).size)

        assertFailsWith<IllegalArgumentException> {
            TrustedCredentials(backend, emptyList(), knownCwts = listOf(token))
        }
        val key = Fixtures.coseKey(KeyType.P256, device.credential.publicKey)
        val nameless = issuer.sign(issuer.claims(DEVICE, GATEWAY, key))
        assertFailsWith<IllegalArgumentException> { trusting(validator, listOf(nameless)) }
    }

    /** A `kid` is not unique (RFC 9528 §3.5.3), so an expired token must not hide the pinned credential or the next. */
    @Test
    fun aRefusedTokenHidesNoOtherWithTheSameKid() = runTest {
        val issuer = issuer()
        val pair = backend.generateKeyPair(KeyType.P256)
        val kid = byteArrayOf(1)
        val key = Fixtures.coseKey(KeyType.P256, pair.publicKey, kid)
        val expired = issuer.sign(issuer.claims(DEVICE, GATEWAY, key, now - 1.hours))
        val renewed = issuer.sign(issuer.claims(DEVICE, GATEWAY, key))
        val pinned = AuthenticationCredential.ccs(CwtClaimsSet("pinned", key))
        val validator = issuer.validator(GATEWAY, DEVICE)
        val identifier = CredentialIdentifier.KeyId(kid)
        for (known in listOf(listOf(expired, renewed), listOf(renewed, expired))) {
            val resolved = trusting(validator, known).resolve(identifier).single()
            assertContentEquals(Cwt.untagged(renewed), resolved.encoded)
        }
        val both = TrustedCredentials(backend, listOf(pinned), cwtValidator = validator, knownCwts = listOf(expired))
        assertEquals(listOf(pinned), both.resolve(identifier))
        val all = TrustedCredentials(backend, listOf(pinned), cwtValidator = validator, knownCwts = listOf(renewed))
        assertEquals(listOf(pinned, AuthenticationCredential.cwt(renewed)), all.resolve(identifier))
    }

    /** An issuer that shares a key with the receiver: a CWT is "protected using a MAC or a signature" (§3.5.3.1). */
    @Test
    fun aTokenWithAMacAuthenticates() = runTest {
        val issuer = issuer()
        val shared = ByteArray(32) { it.toByte() }
        val pair = backend.generateKeyPair(KeyType.P256)
        val claims = issuer.claims(DEVICE, GATEWAY, Fixtures.coseKey(KeyType.P256, pair.publicKey))
        val token = Cwt.mac(claims, shared, MacAlgorithm.HMAC_256_256, backend).encode()
        val validator = TrustedIssuers(
            backend, listOf(CwtIssuer.withSharedKey(NAME, shared, MacAlgorithm.HMAC_256_256)), GATEWAY,
            ExpectedSubject.named(DEVICE), clock,
        )
        val done = Fixtures.handshake(
            backend,
            configs(
                EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_2, local(token, pair),
                issuer.peer(GATEWAY, DEVICE), trusting(issuer.validator(DEVICE, GATEWAY)), trusting(validator),
            ),
        )
        assertEquals(DEVICE, done.responderSession.peerCredential.verifiedClaims?.subject)
    }

    /** The issuer and both peers with ML-DSA (RFC 9964 has its COSE_Keys), over a double that has its sizes. */
    @Test
    fun postQuantumTokens() = runTest {
        val fake = FakePostQuantumBackend()
        val issuer = issuer(fake, KeyType.ML_DSA_65)
        val device = issuer.peer(DEVICE, GATEWAY, keyType = KeyType.ML_DSA_44)
        val gateway = issuer.peer(GATEWAY, DEVICE, keyType = KeyType.ML_DSA_44)
        val done = Fixtures.handshake(
            fake,
            configs(
                EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_PQC_1, device, gateway,
                trusting(issuer.validator(DEVICE, GATEWAY)), trusting(issuer.validator(GATEWAY, DEVICE)),
            ),
        )
        assertEquals(KeyType.ML_DSA_44, done.responderSession.peerCredential.keyType)
        assertEquals(DEVICE, done.responderSession.peerCredential.verifiedClaims?.subject)
    }

    /** A validator of the application's own may fail, or answer for a token that nobody showed it. */
    @Test
    fun aValidatorThatMisbehavesIsNoTrust() = runTest {
        val issuer = issuer()
        val device = issuer.peer(DEVICE, GATEWAY)
        val admin = issuer.claims("admin.example", GATEWAY, null)
        val confused = trusting(CwtValidator { CwtValidation.Trusted(admin) })
        val refused = assertFailsWith<EdhocException> { confused.resolve(device.identifier) }
        assertEquals("The CWT validator answered for another token", refused.message)
        assertEquals("Authentication failed", refused.error.diagnostic)

        val broken = trusting(CwtValidator { throw IllegalStateException("no database") })
        val configs = configs(
            EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_2, device, issuer.peer(GATEWAY, DEVICE),
            trusting(issuer.validator(DEVICE, GATEWAY)), broken,
        )
        val initiator = EdhocInitiator(configs.first, backend)
        val responder = EdhocResponder(configs.second, backend)
        responder.processMessage1(initiator.createMessage1())
        initiator.processMessage2(responder.createMessage2())
        val message3 = initiator.createMessage3().bytes
        assertFailsWith<EdhocException> { responder.processMessage3(message3) }
        assertNull(responder.session)
        assertEquals(EdhocPhase.ABORTED, responder.phase)
    }

    /** The key of a token may be one that EDHOC has no use for, however valid the token is. */
    @Test
    fun aKeyThatEdhocCannotUseIsRefused() = runTest {
        val issuer = issuer()
        // An algorithm key pair (RFC 9964 §3) of an algorithm that kcoap does not know.
        val key = CoseKey(CoseKeyType.AKP, null, ByteArray(40) { 4 }, algorithm = -9999)
        val token = issuer.sign(issuer.claims(DEVICE, GATEWAY, key))
        assertFailsWith<IllegalArgumentException> { AuthenticationCredential.cwt(token) }
        // As a peer sends it.
        val identifier = CredentialIdentifier.decodeFromPlaintext(CredentialIdentifier.Kcwt(token).encoded, "test")
        val refused = assertFailsWith<EdhocException> {
            trusting(issuer.validator(GATEWAY, DEVICE)).resolve(identifier)
        }
        assertEquals("Authentication failed", refused.error.diagnostic)
        assertEquals("The CWT has a key that EDHOC cannot use", refused.message)
        assertEquals(emptyList(), TrustedCredentials(backend, emptyList()).resolve(identifier))
    }

    /** The `key_ops` and `alg` of the COSE_Key bind the peer as they do in a CCS (RFC 9052 §7.1). */
    @Test
    fun aTokenAuthenticatesOnlyAsItsKeyAllows() = runTest {
        val issuer = issuer()
        val pair = backend.generateKeyPair(KeyType.P256)
        val plain = Fixtures.coseKey(KeyType.P256, pair.publicKey)
        val es256 = SignatureAlgorithm.ES256.coseId
        val forSignatures = CoseKey(plain.keyType, plain.curve, plain.x, plain.y, algorithm = es256)
        val token = issuer.sign(issuer.claims(DEVICE, GATEWAY, forSignatures))
        val trust = trusting(issuer.validator(GATEWAY, DEVICE))
        val identifier = CredentialIdentifier.Kcwt(token)
        assertEquals(
            1, Handshake.resolvePeer(trust, identifier, AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2).size,
        )
        val refused = assertFailsWith<EdhocException> {
            Handshake.resolvePeer(trust, identifier, AuthenticationKind.STATIC_DH, CipherSuite.SUITE_2)
        }
        assertEquals("Authentication failed", refused.error.diagnostic)
        assertFailsWith<IllegalArgumentException> { local(token, pair, AuthenticationKind.STATIC_DH) }
    }

    /** The example of the README, "Tokens: an issuer instead of a list". */
    @Test
    fun readmeExample() = runTest {
        val crypto = backend
        val deviceKeys = crypto.generateKeyPair(KeyType.P256)
        val gatewayKeys = crypto.generateKeyPair(KeyType.P256)
        val devicePublicKey = Fixtures.coseKey(KeyType.P256, deviceKeys.publicKey)
        val gatewayPublicKey = Fixtures.coseKey(KeyType.P256, gatewayKeys.publicKey)
        val inventory = setOf("device-17")
        val now = Clock.System.now()

        // The issuer, for example a commissioning tool. Its private key is nowhere else.
        val issuerKeys = crypto.generateKeyPair(KeyType.P256)
        val issuerPublicKey = Fixtures.coseKey(KeyType.P256, issuerKeys.publicKey)
        val deviceToken = Cwt.sign(
            CwtClaimsSet(
                subject = "device-17", confirmationKey = devicePublicKey, issuer = "fleet.example",
                audience = listOf("gateway.example"), issuedAt = now, expirationTime = now + 30.days,
                otherClaims = CborMap(CborText("role") to CborText("sensor")),
            ),
            issuerKeys.privateKey, crypto,
        ).encode()
        val gatewayToken = Cwt.sign(
            CwtClaimsSet(
                subject = "gateway.example", confirmationKey = gatewayPublicKey, issuer = "fleet.example",
                audience = listOf("fleet.example/devices"), issuedAt = now, expirationTime = now + 30.days,
            ),
            issuerKeys.privateKey, crypto,
        ).encode()

        // The device, which got its token, the issuer's public key and the name of its gateway.
        val initiatorConfig = EdhocInitiatorConfig(
            method = EdhocMethod.SIGNATURE_SIGNATURE,
            cipherSuites = listOf(CipherSuite.SUITE_2),
            credentials = listOf(
                LocalCredential.signature(
                    AuthenticationCredential.cwt(deviceToken),
                    CredentialIdentifier.Kcwt(deviceToken),
                    deviceKeys.privateKey,
                ),
            ),
            credentialResolver = TrustedCredentials(
                crypto, credentials = emptyList(),
                cwtValidator = TrustedIssuers(
                    crypto,
                    issuers = listOf(CwtIssuer("fleet.example", issuerPublicKey)),
                    audience = "fleet.example/devices",
                    // Without this, every device of the fleet could pass for the gateway.
                    subject = ExpectedSubject.named("gateway.example"),
                ),
            ),
        )

        // The server, which knows the issuer and no device key.
        val responderConfig = EdhocResponderConfig(
            methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
            cipherSuites = listOf(CipherSuite.SUITE_2),
            credentials = listOf(
                LocalCredential.signature(
                    AuthenticationCredential.cwt(gatewayToken),
                    CredentialIdentifier.Kcwt(gatewayToken),
                    gatewayKeys.privateKey,
                ),
            ),
            credentialResolver = TrustedCredentials(
                crypto, credentials = emptyList(),
                cwtValidator = TrustedIssuers(
                    crypto,
                    issuers = listOf(CwtIssuer("fleet.example", issuerPublicKey)),
                    audience = "gateway.example",
                    subject = ExpectedSubject { claims -> claims.subject in inventory },
                ),
            ),
        )

        val done = Fixtures.handshake(crypto, initiatorConfig to responderConfig)
        val claims = done.responderSession.peerCredential.verifiedClaims
        assertEquals("device-17", claims?.subject)
        assertEquals(CborText("sensor"), claims?.otherClaims?.get(CborText("role")))
        assertEquals("gateway.example", done.initiatorSession.peerCredential.verifiedClaims?.subject)
    }

    private companion object {
        const val NAME = "fleet.example"
        const val DEVICE = "device.example"
        const val GATEWAY = "gateway.example"
        const val PEER = "peer.example"
        const val OTHER = "other.example"
        const val FLEET = "fleet.example/devices"
    }
}
