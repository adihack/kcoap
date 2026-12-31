package dev.kcoap.edhoc

import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/**
 * RFC 9528 §9.8: ephemeral keys, shared secrets and every PRK and key derived from them are gone once the handshake is
 * over, whether it succeeded or failed at any point. The tests see the arrays themselves, as they reach the backend.
 */
class SecretWipingTest {
    private val backend = DefaultCryptoBackend()

    /**
     * Keeps the arrays a state machine computes with: what key agreement returns, the keys of HMAC (every PRK and salt
     * of the key schedule) and of the AEAD, and its nonces. Call number [failAt] throws instead. Transcript hashes are
     * no secrets; they are the salt of PRK_2e, so what comes out of the hash is left out.
     */
    private class Watching(private val delegate: CryptoBackend, private val failAt: Int = 0) : CryptoBackend by delegate {
        private val secrets = mutableListOf<ByteArray>()
        private val public = mutableListOf<ByteArray>()
        private val privateKeys = mutableListOf<PrivateKey>()
        var calls = 0
            private set

        private fun step() {
            if (++calls == failAt) throw IllegalStateException("Backend call $failAt")
        }

        private fun watch(secret: ByteArray): ByteArray = secret.also { if (public.none { hash -> hash === it }) secrets += it }

        override suspend fun digest(algorithm: HashAlgorithm, data: ByteArray): ByteArray {
            step()
            return delegate.digest(algorithm, data).also { public += it }
        }

        override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
            watch(key)
            step()
            return delegate.hmac(algorithm, key, data)
        }

        override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
            watch(key)
            step()
            val aead = delegate.aead(algorithm, key)
            return object : Aead by aead {
                override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
                    watch(nonce)
                    step()
                    return aead.encrypt(nonce, plaintext, associatedData)
                }

                override suspend fun decrypt(nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
                    watch(nonce)
                    step()
                    return aead.decrypt(nonce, ciphertext, associatedData)
                }
            }
        }

        override suspend fun generateKeyPair(type: KeyType): KeyPair {
            step()
            return delegate.generateKeyPair(type).also { privateKeys += it.privateKey }
        }

        override suspend fun keyAgreement(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray {
            step()
            return watch(delegate.keyAgreement(privateKey, peerPublicKey))
        }

        override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray {
            step()
            return delegate.sign(algorithm, privateKey, data)
        }

        override suspend fun verify(algorithm: SignatureAlgorithm, publicKey: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
            step()
            return delegate.verify(algorithm, publicKey, data, signature)
        }

        fun assertWiped(case: String) {
            for ((index, secret) in secrets.withIndex()) {
                assertTrue(secret.all { it == 0.toByte() }, "$case: secret $index of ${secrets.size} (${secret.size} bytes)")
            }
            for (key in privateKeys) assertFailsWith<IllegalStateException>("$case: ephemeral key") { (key as SoftwarePrivateKey).encoded() }
        }
    }

    /**
     * One handshake with [initiator] and [responder] as the backends, to the end as an application without or with
     * message_4 takes it; each side then destroys its session, as its owner does. A failure ends it.
     */
    private suspend fun handshake(
        configs: Pair<EdhocInitiatorConfig, EdhocResponderConfig>,
        initiator: Watching,
        responder: Watching,
        withMessage4: Boolean,
    ): EdhocException? {
        val i = EdhocInitiator(configs.first, initiator)
        val r = EdhocResponder(configs.second, responder)
        var sessions = emptyList<EdhocSession>()
        val failure = try {
            r.processMessage1(i.createMessage1())
            i.processMessage2(r.createMessage2())
            val (message3, session) = i.createMessage3()
            sessions = listOf(session)
            sessions = sessions + r.processMessage3(message3)
            if (withMessage4) i.processMessage4(r.createMessage4())
            i.complete()
            r.complete()
            assertEquals(if (withMessage4) EdhocPhase.PERSISTED else EdhocPhase.COMPLETED, i.phase)
            assertEquals(i.phase, r.phase)
            assertEquals(sessions, listOf(i.session, r.session), "complete() keeps the session")
            null
        } catch (e: EdhocException) {
            e
        }
        i.abort("Over")
        r.abort("Over")
        sessions.forEach { it.destroy() }
        return failure
    }

    private suspend fun configs(method: EdhocMethod, suite: CipherSuite) = Fixtures.configs(backend, method, suite)

    @Test
    fun aHandshakeThatSucceedsLeavesNoSecret() = runTest {
        for (method in EdhocMethod.entries) {
            for (withMessage4 in listOf(false, true)) {
                val initiator = Watching(backend)
                val responder = Watching(backend)
                assertNull(handshake(configs(method, CipherSuite.SUITE_0), initiator, responder, withMessage4))
                initiator.assertWiped("$method, Initiator, message_4 $withMessage4")
                responder.assertWiped("$method, Responder, message_4 $withMessage4")
            }
        }
    }

    /** complete() alone wipes PRK_4e3m, with the session still in use and message_4 out of the question. */
    @Test
    fun completeWipesTheKeyOfMessage4AndKeepsTheSession() = runTest {
        val handshake = Fixtures.handshake(backend, configs(EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_0))
        handshake.initiator.complete()
        handshake.responder.complete()
        assertEquals(EdhocPhase.COMPLETED, handshake.initiator.phase)
        assertEquals(EdhocPhase.COMPLETED, handshake.responder.phase)
        assertFailsWith<IllegalStateException> { handshake.initiator.processMessage4(ByteArray(9)) }
        assertFailsWith<IllegalStateException> { handshake.responder.createMessage4() }
        assertEquals(32, handshake.initiator.session!!.prkOut().size)
        assertEquals(32, handshake.responder.session!!.prkOut().size)
        assertEquals(handshake.responderSession.peerCredential, handshake.responder.session!!.peerCredential)

        // Before the session is complete, there is nothing to complete.
        val early = EdhocInitiator(configs(EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_0).first, backend)
        early.createMessage1()
        early.complete()
        assertEquals(EdhocPhase.WAIT_M2, early.phase)
    }

    /** The backend fails at every one of its calls in turn, on each side. */
    @Test
    fun aHandshakeThatFailsAnywhereLeavesNoSecret() = runTest {
        for (method in listOf(EdhocMethod.SIGNATURE_SIGNATURE, EdhocMethod.STATIC_DH_STATIC_DH)) {
            val configs = configs(method, CipherSuite.SUITE_2)
            val calls = Watching(backend).let { i -> Watching(backend).let { r -> handshake(configs, i, r, true); i.calls to r.calls } }
            assertTrue(calls.first > 20 && calls.second > 20, "$calls")
            for (failAt in 1..calls.first) {
                val watched = Watching(backend, failAt)
                assertNotNull(handshake(configs, watched, Watching(backend), true), "call $failAt")
                watched.assertWiped("$method, Initiator, call $failAt")
            }
            for (failAt in 1..calls.second) {
                val watched = Watching(backend, failAt)
                assertNotNull(handshake(configs, Watching(backend), watched, true), "call $failAt")
                watched.assertWiped("$method, Responder, call $failAt")
            }
        }
    }

    /** A message that does not decrypt or verify, as an attacker sends it, wipes the keys that found it out. */
    @Test
    fun aTamperedMessageLeavesNoSecret() = runTest {
        for (method in listOf(EdhocMethod.SIGNATURE_SIGNATURE, EdhocMethod.STATIC_DH_STATIC_DH)) {
            for (tampered in 2..4) {
                val (initiatorConfig, responderConfig) = configs(method, CipherSuite.SUITE_0)
                val initiatorBackend = Watching(backend)
                val responderBackend = Watching(backend)
                val i = EdhocInitiator(initiatorConfig, initiatorBackend)
                val r = EdhocResponder(responderConfig, responderBackend)
                fun ByteArray.tamper(message: Int) = also { if (message == tampered) it[it.size - 1] = (it.last() + 1).toByte() }
                assertFailsWith<EdhocException> {
                    r.processMessage1(i.createMessage1())
                    i.processMessage2(r.createMessage2().tamper(2))
                    r.processMessage3(i.createMessage3().bytes.tamper(3))
                    i.processMessage4(r.createMessage4().tamper(4))
                }
                val case = "$method, message_$tampered"
                if (tampered == 3) responderBackend.assertWiped(case) else initiatorBackend.assertWiped(case)
            }
        }
    }

    /** The PRK of each candidate that is not the peer goes, whether its signature is wrong or its key is none. */
    @Test
    fun theSecretsOfRejectedCandidatesAreWiped() = runTest {
        val suite = CipherSuite.SUITE_2
        suspend fun candidate() = Fixtures.ccsCredential(backend, AuthenticationKind.SIGNATURE, KeyType.P256, byteArrayOf(1))
        val peer = candidate()
        val offCurve = peer.credential.publicKey.also { it[it.size - 1] = (it.last() + 1).toByte() }
        val damaged = AuthenticationCredential.ccs(CwtClaimsSet("damaged", Fixtures.coseKey(KeyType.P256, offCurve)))
        val authenticator = SignatureOrMac(KeySchedule(suite, backend), backend)
        val kind = AuthenticationKind.SIGNATURE
        fun input(credential: AuthenticationCredential) =
            AuthenticationInput(KeySchedule.MAC_3, null, peer.identifier, ByteArray(32), credential, emptyList())
        val mac = authenticator.mac(ByteArray(32) { 7 }, input(peer.credential), kind)
        val signature = authenticator.create(mac, input(peer.credential), kind, peer.privateKey)

        suspend fun verify(candidates: List<AuthenticationCredential>, prks: MutableList<ByteArray>) = authenticator.firstVerified(
            "Signature_or_MAC_3", candidates, kind, signature,
            prkFor = { ByteArray(32) { 7 }.also(prks::add) },
            inputFor = ::input,
        )
        val prks = mutableListOf<ByteArray>()
        val verified = verify(listOf(candidate().credential, damaged, peer.credential), prks)
        assertEquals(peer.credential, verified.credential)
        assertEquals(mac.toList(), verified.mac.toList())
        assertEquals(listOf(true, true, false), prks.map { prk -> prk.all { it == 0.toByte() } })

        prks.clear()
        assertFailsWith<EdhocException> { verify(listOf(damaged), prks) }
        assertEquals(ByteArray(32).toList(), prks.single().toList())
    }

    /** RFC 9528 Appendix H: a key update that fails halfway leaves the old keys in place and the new one wiped. */
    @Test
    fun aFailedKeyUpdateWipesTheNewKey() = runTest {
        val watched = Watching(backend)
        val session = EdhocSession(
            EdhocRole.INITIATOR, EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_0, cid("00"), cid("01"),
            CredentialIdentifier.KeyId(byteArrayOf(1)), configs(EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_0).first.credentials.first().credential,
            ByteArray(32) { 1 }, ByteArray(32) { 2 }, watched,
        )
        session.keyUpdate(byteArrayOf(1))
        val calls = watched.calls
        val prkOut = session.prkOut().toList()
        val failing = Watching(backend, failAt = calls)
        val other = EdhocSession(
            EdhocRole.INITIATOR, EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_0, cid("00"), cid("01"),
            session.peerCredentialIdentifier, session.peerCredential, ByteArray(32) { 1 }, ByteArray(32) { 2 }, failing,
        )
        assertFailsWith<IllegalStateException> { other.keyUpdate(byteArrayOf(1)) }
        assertEquals(ByteArray(32) { 1 }.toList(), other.prkOut().toList(), "still the old key")
        assertTrue(prkOut != other.prkOut().toList())
        other.destroy()
        failing.assertWiped("key update")
    }
}
