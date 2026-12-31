package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.OptionSet
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.Stress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class OscorePartsTest {
    private val secret = ByteArray(16) { it.toByte() }

    @Test
    fun optionValueEncodings() {
        // RFC 8613 Appendix C.4, C.5 and C.6 option values.
        assertEquals("0914", OscoreOptionValue(byteArrayOf(0x14), ByteArray(0)).encode().toHex())
        assertEquals("091400", OscoreOptionValue(byteArrayOf(0x14), byteArrayOf(0)).encode().toHex())
        assertEquals("19140837cbf3210017a2d3", OscoreOptionValue(byteArrayOf(0x14), ByteArray(0), "37cbf3210017a2d3".hexToBytes()).encode().toHex())
        assertEquals("", OscoreOptionValue().encode().toHex(), "C.7: nothing present, empty value")
        assertEquals("0100", OscoreOptionValue(partialIv = byteArrayOf(0)).encode().toHex(), "C.8")

        val decoded = OscoreOptionValue.decode("19140837cbf3210017a2d3aa".hexToBytes())
        assertEquals("14", decoded.partialIv?.toHex())
        assertEquals("37cbf3210017a2d3", decoded.kidContext?.toHex())
        assertEquals("aa", decoded.kid?.toHex())
        assertEquals("OscoreOptionValue(piv=14, kid=aa, kidContext=37cbf3210017a2d3)", decoded.toString())
        val empty = OscoreOptionValue.decode(ByteArray(0))
        assertNull(empty.partialIv)
        assertNull(empty.kid)
        assertNull(empty.kidContext)
    }

    @Test
    fun malformedOptionValues() {
        val bad = listOf(
            "20" to "reserved flag",
            "06" to "reserved Partial IV length",
            "02 01" to "truncated Partial IV",
            "10" to "kid context flag without length",
            "10 05 01" to "truncated kid context",
            "01 01 ff" to "trailing bytes without kid",
        )
        for ((hex, reason) in bad) {
            val error = assertFailsWith<OscoreException>(reason) { OscoreOptionValue.decode(hex.replace(" ", "").hexToBytes()) }
            assertEquals(OscoreError.DECODE_FAILED, error.error)
        }
        assertFailsWith<IllegalArgumentException> { OscoreOptionValue(partialIv = ByteArray(6)) }
        assertFailsWith<IllegalArgumentException> { OscoreOptionValue(kidContext = ByteArray(256)) }
    }

    @Test
    fun replayWindowFollowsRfc6347() {
        val window = ReplayWindow(32)
        assertTrue(window.accept(5))
        assertFalse(window.accept(5), "duplicate")
        assertTrue(window.accept(3), "older but inside the window")
        assertTrue(window.accept(40))
        assertTrue(window.isReplay(5), "fell out of the window")
        assertFalse(window.isReplay(20))
        assertTrue(window.accept(20))
        assertTrue(window.isReplay(20))
        assertTrue(window.accept(200), "a jump clears the history")
        assertFalse(window.isReplay(199))
        assertEquals(200, window.highest)
        assertFailsWith<IllegalArgumentException> { ReplayWindow(65) }
    }

    @Test
    fun partialIvEncoding() {
        assertEquals("00", OscoreProtection.encodePartialIv(0).toHex())
        assertEquals("14", OscoreProtection.encodePartialIv(20).toHex())
        assertEquals("0100", OscoreProtection.encodePartialIv(256).toHex())
        assertEquals("ffffffffff", OscoreProtection.encodePartialIv(SecurityContext.MAX_SEQUENCE_NUMBER).toHex())
    }

    /** RFC 8613 Appendix B.1.1: a restart continues after the persisted block, never reusing a number. */
    @Test
    fun sequenceNumbersSurviveRestarts() = runTest {
        val store = EphemeralSequenceNumberStore()
        val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2))
        val first = SecurityContext.derive(parameters, DefaultCryptoBackend(), store, persistInterval = 10)
        repeat(3) { first.takeSequenceNumber() }
        assertEquals(3, first.peekSequenceNumber())
        assertEquals(10, store.load(parameters.name))

        val restarted = SecurityContext.derive(parameters, DefaultCryptoBackend(), store, persistInterval = 10)
        assertEquals(10, restarted.takeSequenceNumber())
        assertEquals(20, store.load(parameters.name))
        assertFailsWith<IllegalArgumentException> { SecurityContext.derive(parameters, DefaultCryptoBackend(), store, persistInterval = 0) }
        assertFailsWith<IllegalArgumentException>("more than the Partial IV range") {
            SecurityContext.derive(parameters, DefaultCryptoBackend(), store, persistInterval = SecurityContext.MAX_SEQUENCE_NUMBER + 2)
        }
    }

    @Test
    fun exhaustedSequenceNumbersStopTheContext() = runTest {
        val store = EphemeralSequenceNumberStore()
        val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2))
        store.store(parameters.name, SecurityContext.MAX_SEQUENCE_NUMBER)
        val context = SecurityContext.derive(parameters, DefaultCryptoBackend(), store)
        assertEquals(SecurityContext.MAX_SEQUENCE_NUMBER, context.takeSequenceNumber())
        val error = assertFailsWith<OscoreException> { context.takeSequenceNumber() }
        assertEquals(OscoreError.SEQUENCE_EXHAUSTED, error.error)
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, error.toMessageSecurityException().responseCode)
    }

    /**
     * RFC 8613 §7.2: requests that are protected at the same time never get the same number, which would be the same
     * nonce, also while blocks of numbers are persisted; and §7.4: of copies of a request that arrive at the same
     * time the replay window admits exactly one. On targets with threads the calls really run at the same time.
     */
    @Test
    fun rfc8613Section7_2NumbersAndTheReplayWindowHoldUnderConcurrency() = runTest {
        val (context, _) = contexts()
        withContext(Dispatchers.Default) {
            val numbers = List(50) { async { List(40) { context.takeSequenceNumber() } } }.awaitAll().flatten()
            assertEquals((0L until 2_000L).toList(), numbers.sorted(), "each number once, none left out")

            for (sequence in 0L until 40L) {
                val admissions = List(16) { async { context.admit(sequence, echo = null) } }.awaitAll()
                assertEquals(1, admissions.count { it == SecurityContext.Admission.Accepted }, "Partial IV $sequence")
                assertEquals(15, admissions.count { it == SecurityContext.Admission.Replay }, "Partial IV $sequence")
            }
        }
    }

    /** The two contexts of a pair; one with `numbersLeft` has that many Sender Sequence Numbers left. */
    private suspend fun contexts(clientNumbersLeft: Long? = null, serverNumbersLeft: Long? = null): Pair<SecurityContext, SecurityContext> {
        suspend fun context(senderId: Byte, recipientId: Byte, numbersLeft: Long?): SecurityContext {
            val parameters = SecurityContextParameters(secret, byteArrayOf(senderId), byteArrayOf(recipientId))
            val store = EphemeralSequenceNumberStore()
            if (numbersLeft != null) store.store(parameters.name, SecurityContext.MAX_SEQUENCE_NUMBER + 1 - numbersLeft)
            return SecurityContext.derive(parameters, DefaultCryptoBackend(), store, freshness = FreshnessPolicy.ASSUME_FRESH)
        }
        return context(1, 2, clientNumbersLeft) to context(2, 1, serverNumbersLeft)
    }

    private val get = CoapMessage.request(CoapCode.GET) { options { uriPath("x") } }

    private suspend fun assertRefused(expected: OscoreError, message: String, block: suspend () -> Unit) {
        val error = assertFailsWith<OscoreException>(message) { block() }
        assertEquals(expected, error.error, message)
    }

    /**
     * RFC 8613 §7.2.1: once the last number is used, the endpoint processes no more messages with the context. That
     * includes a response that would take the request's nonce, and a request, whose client is told to get a new
     * context.
     */
    @Test
    fun rfc8613Section7_2_1AnExhaustedContextStopsAnswering() = runTest {
        val (client, server) = contexts(serverNumbersLeft = 1)
        suspend fun receive() = OscoreProtection.unprotectRequest(OscoreProtection.protectRequest(client, get).first) { _, _ -> server }.binding
        suspend fun answer(binding: RequestBinding, newPartialIv: Boolean) =
            OscoreProtection.protectResponse(binding, CoapMessage.response(get, CoapCode.CONTENT), newPartialIv)
        val (first, second) = receive() to receive()

        assertFalse(server.isExhausted)
        val last = OscoreOptionValue.decode(answer(first, newPartialIv = true).options.oscore!!)
        assertEquals("ffffffffff", last.partialIv?.toHex(), "the last number still protects a response")

        assertTrue(server.isExhausted)
        assertRefused(OscoreError.SEQUENCE_EXHAUSTED, "a request verified before, with its own nonce") { answer(second, newPartialIv = false) }
        assertRefused(OscoreError.SEQUENCE_EXHAUSTED, "and with a new Partial IV") { answer(second, newPartialIv = true) }
        assertRefused(OscoreError.CONTEXT_NOT_FOUND, "a new request") { receive() }
    }

    @Test
    fun rfc8613Section7_2_1AContextRestoredWithoutNumbersIsExhaustedAtOnce() = runTest {
        val (client, server) = contexts(serverNumbersLeft = 0)

        assertTrue(server.isExhausted)
        assertRefused(OscoreError.CONTEXT_NOT_FOUND, "request") {
            OscoreProtection.unprotectRequest(OscoreProtection.protectRequest(client, get).first) { _, _ -> server }
        }
    }

    /** The answer to a client's last request belongs to the Recipient Context, so it is still read (§7.2.1). */
    @Test
    fun rfc8613Section7_2_1TheLastRequestStillTakesItsResponse() = runTest {
        val (client, server) = contexts(clientNumbersLeft = 1)
        val (request, binding) = OscoreProtection.protectRequest(client, get)
        val received = OscoreProtection.unprotectRequest(request) { _, _ -> server }.binding
        val response = OscoreProtection.protectResponse(received, CoapMessage.response(get, CoapCode.CONTENT), newPartialIv = false)

        assertEquals(CoapCode.CONTENT, OscoreProtection.unprotectResponse(binding, response).first.code)
        assertRefused(OscoreError.SEQUENCE_EXHAUSTED, "the next request") { OscoreProtection.protectRequest(client, get) }
    }

    /**
     * RFC 8613 §4.1.3.7: a message that has an OSCORE option already is not protected again, whatever put the
     * option there, and no Sender Sequence Number is spent on it.
     */
    @Test
    fun rfc8613Section4_1_3_7AMessageWithAnOscoreOptionIsNotProtected() = runTest {
        val (client, server) = contexts()
        val (request, _) = OscoreProtection.protectRequest(client, get)
        val binding = OscoreProtection.unprotectRequest(request) { _, _ -> server }.binding
        val response = OscoreProtection.protectResponse(binding, CoapMessage.response(get, CoapCode.CONTENT), newPartialIv = false)
        val (clientNext, serverNext) = client.peekSequenceNumber() to server.peekSequenceNumber()

        assertRefused(OscoreError.ALREADY_PROTECTED, "a protected request") { OscoreProtection.protectRequest(client, request) }
        assertRefused(OscoreError.ALREADY_PROTECTED, "a protected response") { OscoreProtection.protectResponse(binding, response, newPartialIv = true) }

        assertEquals(clientNext to serverNext, client.peekSequenceNumber() to server.peekSequenceNumber(), "no number is spent")
        val error = OscoreException(OscoreError.ALREADY_PROTECTED).toMessageSecurityException()
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, error.responseCode)
    }

    /**
     * RFC 8613 Figure 5 (RFC 9175 §2.2.1 for Echo): options in both classes go inside, because this endpoint is not
     * a proxy, so nobody on the way reads or changes them.
     */
    @Test
    fun rfc8613Section4_1OptionsInBothClassesGoInside() = runTest {
        val (client, server) = contexts()
        val both = listOf(CoapOptions.SIZE1, CoapOptions.SIZE2, CoapOptions.NO_RESPONSE, CoapOptions.ECHO).map { CoapOption(it.number, byteArrayOf(2)) }
        fun CoapMessage.withBoth() = toBuilder().options { addAll(both) }.build()

        val request = get.withBoth()
        val (protectedRequest, clientBinding) = OscoreProtection.protectRequest(client, request)
        val verified = OscoreProtection.unprotectRequest(protectedRequest) { _, _ -> server }
        val response = CoapMessage.response(request, CoapCode.CONTENT).withBoth()
        val protectedResponse = OscoreProtection.protectResponse(verified.binding, response, newPartialIv = false)

        for (outer in listOf(protectedRequest, protectedResponse)) {
            assertEquals(listOf(CoapOptions.OSCORE.number), outer.options.map { it.number }, "nothing else is outside")
        }
        assertEquals(request, verified.message)
        assertEquals(response, OscoreProtection.unprotectResponse(clientBinding, protectedResponse).first)
    }

    /**
     * RFC 8613 §4.1.3.6: "The client MAY set the Outer No-Response value to 26 ... if the Inner value is set to 26".
     * For a proxy only: a server gets no hint outside, nor does a proxy when some responses are wanted.
     */
    @Test
    fun rfc8613Section4_1_3_6AProxyIsToldThatNoResponseIsWanted() = runTest {
        val (client, server) = contexts()
        suspend fun outerNoResponse(value: Int, proxy: OptionSet.Builder.() -> Unit): Int? {
            val request = CoapMessage.request(CoapCode.GET) {
                options {
                    noResponse(value)
                    proxy()
                }
            }
            val protected = OscoreProtection.protectRequest(client, request).first
            val verified = OscoreProtection.unprotectRequest(protected) { _, _ -> server }.message
            assertEquals(value, verified.options.noResponse)
            return protected.options.noResponse
        }

        assertEquals(26, outerNoResponse(26) { proxyScheme("coap").uriHost("192.0.2.7") })
        assertEquals(26, outerNoResponse(26) { proxyUri("coap://192.0.2.7/r") })
        assertNull(outerNoResponse(2) { proxyScheme("coap").uriHost("192.0.2.7") })
        assertNull(outerNoResponse(26) { uriHost("192.0.2.7") })
    }

    @Test
    fun parameterValidation() {
        assertFailsWith<IllegalArgumentException>("empty secret") { SecurityContextParameters(ByteArray(0), byteArrayOf(1), byteArrayOf(2)) }
        assertFailsWith<IllegalArgumentException>("Sender ID too long") { SecurityContextParameters(secret, ByteArray(8), byteArrayOf(2)) }
        assertFailsWith<IllegalArgumentException>("Recipient ID too long") { SecurityContextParameters(secret, byteArrayOf(1), ByteArray(8)) }
        assertFailsWith<IllegalArgumentException>("equal IDs") { SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException>("SHAKE HKDF") {
            SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), hkdfAlgorithm = HashAlgorithm.SHAKE256)
        }
        assertFailsWith<IllegalArgumentException>("window") { SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), replayWindowSize = 0) }
        assertFailsWith<IllegalArgumentException>("kid context without ID Context") {
            SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), includeIdContext = true)
        }
        // AES-CCM-16-64-128 has a 13-byte nonce, so IDs may be 7 bytes; GCM's 12-byte nonce allows 6.
        SecurityContextParameters(secret, ByteArray(7), byteArrayOf(2))
        assertFailsWith<IllegalArgumentException> {
            SecurityContextParameters(secret, ByteArray(7), byteArrayOf(2), aeadAlgorithm = AeadAlgorithm.A128GCM)
        }
    }

    /** A guard for whoever adds an algorithm: the parameters take every one there is, with the longest IDs it allows. */
    @Test
    fun rfc8613Section12_6EveryAeadHasRoomForThePartialIv() {
        for (algorithm in AeadAlgorithm.entries) {
            assertTrue(algorithm.nonceLength >= 7, "$algorithm has a nonce of ${algorithm.nonceLength} bytes")
            val longest = ByteArray(algorithm.nonceLength - 6) { 1 }
            SecurityContextParameters(secret, longest, byteArrayOf(), aeadAlgorithm = algorithm)
            assertFailsWith<IllegalArgumentException>(algorithm.name) {
                SecurityContextParameters(secret, longest + 1, byteArrayOf(), aeadAlgorithm = algorithm)
            }
        }
    }

    /** Refused at once, not at the first request. Without `includeIdContext` its length does not matter (§3.3). */
    @Test
    fun rfc8613Section6_1AnIdContextThatFitsNoRequestIsRefused() {
        fun parameters(length: Int, isIncluded: Boolean) = SecurityContextParameters(
            secret, byteArrayOf(1), byteArrayOf(2), idContext = ByteArray(length), includeIdContext = isIncluded,
        )
        parameters(255, isIncluded = true)
        parameters(256, isIncluded = false)
        assertFailsWith<IllegalArgumentException> { parameters(256, isIncluded = true) }
    }

    /** §3.3: the same Recipient ID with another ID Context is another client. */
    @Test
    fun rfc8613Section3_3AnIdentityIsTheRecipientIdAndTheIdContext() {
        val identity = OscoreIdentity(byteArrayOf(0x0a), byteArrayOf(1, 2))
        assertEquals(OscoreIdentity(byteArrayOf(0x0a), byteArrayOf(1, 2)), identity)
        assertEquals(OscoreIdentity(byteArrayOf(0x0a), byteArrayOf(1, 2)).hashCode(), identity.hashCode())
        val others = listOf<Any>(
            OscoreIdentity(byteArrayOf(0x0b), byteArrayOf(1, 2)),
            OscoreIdentity(byteArrayOf(0x0a), byteArrayOf(1, 3)),
            OscoreIdentity(byteArrayOf(0x0a), null),
            identity.description,
        )
        for (other in others) assertNotEquals<Any>(identity, other)
        identity.idContext!![0] = 9
        assertContentEquals(byteArrayOf(1, 2), identity.idContext, "a copy each time")
        assertNull(OscoreIdentity(byteArrayOf(0x0a), null).idContext)
        assertEquals("OSCORE rid=0a idc=0102", identity.toString())
    }

    @Test
    fun descriptionsNeverShowSecrets() = runTest {
        val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), idContext = byteArrayOf(3))
        assertEquals("SecurityContextParameters(sid=01,rid=02,idc=03, AES_CCM_16_64_128)", parameters.toString())
        val context = ephemeralContext(parameters, DefaultCryptoBackend())
        assertEquals("SecurityContext(sid=01,rid=02,idc=03)", context.toString())
        assertEquals("sid=01,rid=02,idc=03", context.name)
        assertEquals(AeadAlgorithm.AES_CCM_16_64_128, context.aeadAlgorithm)
        assertContentEquals(secret, parameters.masterSecret())
        assertContentEquals(ByteArray(0), parameters.masterSalt())
        assertContentEquals(byteArrayOf(3), context.idContext)
        assertEquals("Decryption failed: tag", OscoreException(OscoreError.DECRYPTION_FAILED, "tag").message)
    }

    /** RFC 8613 §3.2.1 runs on copies of the Master Secret and Salt; they and the PRK are wiped afterwards. */
    @Test
    fun derivationWipesItsCopiesOfTheSecrets() = runTest {
        val default = DefaultCryptoBackend()
        val calls = mutableListOf<Pair<ByteArray, ByteArray>>()
        val recording = object : CryptoBackend by default {
            override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
                calls += key to data
                return default.hmac(algorithm, key, data)
            }
        }
        val salt = byteArrayOf(9, 8, 7)
        val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), masterSalt = salt)
        ephemeralContext(parameters, recording)

        val (saltCopy, secretCopy) = calls.first()
        val prk = calls[1].first
        assertTrue(saltCopy.all { it == 0.toByte() } && saltCopy.size == salt.size, "Master Salt copy wiped")
        assertTrue(secretCopy.all { it == 0.toByte() } && secretCopy.size == secret.size, "Master Secret copy wiped")
        assertTrue(prk.all { it == 0.toByte() }, "PRK wiped")
        assertTrue(calls.drop(1).all { (key, _) -> key === prk }, "every Expand step used the same PRK")
        assertContentEquals(secret, parameters.masterSecret(), "the parameters keep their own copy")
        assertContentEquals(salt, parameters.masterSalt())
    }

    /** The context works without the Master Secret, so its owner can wipe it as soon as the keys are there. */
    @Test
    fun aContextOutlivesItsDestroyedParameters() = runTest {
        val crypto = DefaultCryptoBackend()
        val salt = byteArrayOf(9)
        val id = byteArrayOf(3)
        val ofClient =
            SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), salt, idContext = id, includeIdContext = true)
        val ofServer = SecurityContextParameters(secret, byteArrayOf(2), byteArrayOf(1), salt, idContext = id)
        val client = ephemeralContext(ofClient, crypto)
        val server = ephemeralContext(ofServer, crypto)
        ofClient.destroy()
        ofServer.destroy()
        ofServer.destroy() // does nothing

        val request = CoapMessage.request(CoapCode.GET) { options { uriPath("temp") } }
        val (protected, _) = OscoreProtection.protectRequest(client, request)
        val verified = OscoreProtection.unprotectRequest(protected) { kid, kidContext ->
            assertContentEquals(byteArrayOf(1), kid)
            assertContentEquals(byteArrayOf(3), kidContext)
            server
        }
        assertEquals(request.options, verified.message.options)

        val store = object : SequenceNumberStore {
            override suspend fun load(contextName: String): Long? = error("asked")

            override suspend fun store(contextName: String, limit: Long) = error("written")
        }
        assertFailsWith<IllegalStateException> { ofClient.masterSecret() }
        assertFailsWith<IllegalStateException> { ofClient.masterSalt() }
        val error = assertFailsWith<IllegalStateException>("a mistake of the caller") {
            SecurityContext.derive(ofClient, crypto, store)
        }
        assertEquals("The parameters sid=01,rid=02,idc=03 are destroyed", error.message, "the store was not asked")
    }

    /**
     * A client revoked while a request of it arrives: what is read of parameters that another thread destroys is whole,
     * or nothing. Zeros would be a Master Secret that everybody knows.
     */
    @Test
    fun parametersDestroyedWhileTheyAreReadAreNeverReadAsZeros() = runTest {
        val secret = ByteArray(32) { (it + 1).toByte() }
        val salt = ByteArray(8) { (it + 1).toByte() }
        Stress.run(iterations = 200) {
            val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), salt)
            // The Master Secret followed by the Master Salt, as each reader saw them until they were destroyed.
            fun reader(read: () -> ByteArray?) = suspend {
                val reads = mutableListOf<ByteArray>()
                try {
                    repeat(50) { read()?.let { reads += it } }
                } catch (_: IllegalStateException) {
                }
                reads
            }
            val results = Stress.race(
                reader { parameters.masterSecret() + parameters.masterSalt() },
                reader { parameters.withIdContext(byteArrayOf(3), true)?.run { masterSecret() + masterSalt() } },
                suspend { mutableListOf<ByteArray>().also { parameters.destroy() } },
            )
            for (read in results.flatMap { it.getOrThrow() }) assertContentEquals(secret + salt, read)
            assertNull(parameters.withIdContext(byteArrayOf(3), true))
        }
    }

    /**
     * A platform may miss an AEAD only when a message is sealed, as Android 8 does ChaCha20-Poly1305, so derivation
     * asks: a context that fails at each message must not be there. Nothing is derived or recorded for it.
     */
    @Test
    fun anAeadThePlatformLacksIsRefusedAtOnce() = runTest {
        val default = DefaultCryptoBackend()
        var isUsed = false
        val lacking = object : CryptoBackend by default {
            override suspend fun supports(algorithm: AeadAlgorithm): Boolean = algorithm != AeadAlgorithm.CHACHA20_POLY1305

            override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
                isUsed = true
                return default.hmac(algorithm, key, data)
            }
        }
        val store = object : SequenceNumberStore {
            override suspend fun load(contextName: String): Long? = null.also { isUsed = true }

            override suspend fun store(contextName: String, limit: Long) {
                isUsed = true
            }
        }
        val parameters =
            SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), aeadAlgorithm = AeadAlgorithm.CHACHA20_POLY1305)
        val cause = assertNotDerived { SecurityContext.derive(parameters, lacking, store) }
        val refused = assertIs<UnsupportedAlgorithmException>(cause)
        assertEquals("CHACHA20_POLY1305", refused.algorithm)
        assertFalse(isUsed, "no key derived, nothing stored")

        SecurityContext.derive(SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2)), lacking, store)
        assertTrue(isUsed, "another AEAD of the same backend works")
    }

    /** The keys the backend got for AEADs it then could not build belong to no context: they are wiped. */
    @Test
    fun aBackendThatCannotBuildTheAeadGetsItsKeysWiped() = runTest {
        val default = DefaultCryptoBackend()
        val keys = mutableListOf<ByteArray>()
        // The Sender AEAD is built, the Recipient AEAD fails, as when a platform lacks the algorithm.
        val failing = object : CryptoBackend by default {
            override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
                keys += key
                if (keys.size == 2) throw UnsupportedAlgorithmException(algorithm.name)
                return default.aead(algorithm, key)
            }
        }
        val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2))
        assertIs<UnsupportedAlgorithmException>(assertNotDerived { ephemeralContext(parameters, failing) })

        val expected = SecurityContext.deriveKeys(parameters, default)
        assertEquals(listOf(expected.senderKey.size, expected.recipientKey.size), keys.map { it.size })
        assertFalse(expected.senderKey.all { it == 0.toByte() }, "the real keys are not zero")
        assertTrue(keys.all { key -> key.all { it == 0.toByte() } }, "Sender and Recipient Key wiped")
    }

    /** A backend failing during HKDF-Expand (§3.2.1) fails the derivation, with its exception as the cause. */
    @Test
    fun aFailingKeyExpansionReachesTheCaller() = runTest {
        val default = DefaultCryptoBackend()
        val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2))
        // HMAC call 1 is the Extract; 2, 3 and 4 expand the Sender Key, the Recipient Key and the Common IV.
        for (failingCall in 2..4) {
            var calls = 0
            var aeads = 0
            val failing = object : CryptoBackend by default {
                override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
                    if (++calls == failingCall) throw IllegalStateException("HMAC $failingCall failed")
                    return default.hmac(algorithm, key, data)
                }

                override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
                    aeads++
                    return default.aead(algorithm, key)
                }
            }
            val error = assertIs<IllegalStateException>(assertNotDerived { ephemeralContext(parameters, failing) })
            assertEquals("HMAC $failingCall failed", error.message)
            assertEquals(0, aeads, "no AEAD was built after a failed expansion")
        }
    }

    /** A GCM context works end to end too; only the nonce length differs. */
    @Test
    fun otherAeadAlgorithms() = runTest {
        val crypto = DefaultCryptoBackend()
        // ChaCha20/Poly1305 where the platform has it (WebCrypto does not).
        val candidates = listOf(AeadAlgorithm.A128GCM, AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.AES_CCM_16_128_128)
        for (algorithm in candidates.filter { crypto.supports(it) }) {
            val client = ephemeralContext(SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2), aeadAlgorithm = algorithm), crypto)
            val server = ephemeralContext(SecurityContextParameters(secret, byteArrayOf(2), byteArrayOf(1), aeadAlgorithm = algorithm), crypto)
            assertEquals(algorithm, client.aeadAlgorithm)
            val request = CoapMessage.request(CoapCode.GET) { options { uriPath("x") } }
            val (protected, _) = OscoreProtection.protectRequest(client, request)
            val decrypted = OscoreProtection.unprotectRequest(protected) { _, _ -> server }.message
            assertEquals(request, decrypted, algorithm.name)
        }
    }
}
