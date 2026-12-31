package dev.kcoap.edhoc

import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborMap
import dev.kcoap.common.toHex
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.ByteMutator
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * [EdhocFuzzTest] for every method and every suite the platform runs, for message_4 and the error messages, and for the
 * parsers by themselves: message_1 and the plaintexts are read before the peer is authenticated, and behind the
 * encryption no mutation of a message reaches the last of them.
 */
class EdhocMessageFuzzTest {
    private val backend = DefaultCryptoBackend()

    /** A changed message_2, message_3 or message_4 ends the session, with every method and suite. */
    @Test
    fun changedMessagesCompleteNothingWithAnyMethodAndSuite() = runTest {
        val random = Random(0xED1)
        for (method in EdhocMethod.entries) {
            for (suite in Fixtures.registeredSuitesRunBy(backend, method)) {
                val configs = Fixtures.configs(backend, method, suite)
                val rounds = if (suite == CipherSuite.SUITE_0) 24 else 6
                repeat(rounds) { round ->
                    val initiator = EdhocInitiator(configs.first, backend)
                    val responder = EdhocResponder(configs.second, backend)
                    responder.processMessage1(initiator.createMessage1())
                    val message2 = responder.createMessage2()
                    val label = "$method, suite ${suite.value}, round $round"
                    if (round % 3 == 0) {
                        val changed = change(message2, random)
                        expectFailure(label, changed) { initiator.processMessage2(changed) }
                        assertAborted(initiator.phase, initiator.session, label)
                        return@repeat
                    }
                    initiator.processMessage2(message2)
                    val message3 = initiator.createMessage3().bytes
                    if (round % 3 == 1) {
                        val changed = change(message3, random)
                        expectFailure(label, changed) { responder.processMessage3(changed) }
                        assertAborted(responder.phase, responder.session, label)
                        return@repeat
                    }
                    responder.processMessage3(message3)
                    val changed = change(responder.createMessage4(), random)
                    expectFailure(label, changed) { initiator.processMessage4(changed) }
                    assertAborted(initiator.phase, initiator.session, label)
                }
            }
        }
    }

    /** RFC 9528 §3.1: EDHOC has one encoding for each message, so what decodes encodes to the same bytes. */
    @Test
    fun rfc9528Section3_1WhatDecodesHasNoOtherEncoding() {
        val random = Random(0xED2)
        val ead = listOf(EadItem(0, byteArrayOf(1, 2)), EadItem(-24, byteArrayOf(9)), EadItem(300))
        val messages1 = listOf(
            Message1(0, listOf(0), ByteArray(32) { 7 }, ConnectionIdentifier.ofInt(-14), emptyList()),
            Message1(3, listOf(6, 2), ByteArray(32) { 7 }, ConnectionIdentifier(byteArrayOf(0x18)), ead),
        )
        fuzz(messages1.map { it.encode() }, random) { Message1.decode(it).encode() }

        val plaintexts = identifiers().flatMap { identifier ->
            listOf(
                AuthenticatedPlaintext(ConnectionIdentifier(byteArrayOf(1, 2)), identifier, ByteArray(8) { 3 }, ead),
                AuthenticatedPlaintext(ConnectionIdentifier.ofInt(5), identifier, ByteArray(64) { 3 }, emptyList()),
            )
        }
        fuzz(plaintexts.map { it.encode() }, random) {
            AuthenticatedPlaintext.decode(it, withConnectionIdentifier = true, "PLAINTEXT_2").encode()
        }
        fuzz(identifiers().map { AuthenticatedPlaintext(null, it, ByteArray(8) { 3 }, ead).encode() }, random) {
            AuthenticatedPlaintext.decode(it, withConnectionIdentifier = false, "PLAINTEXT_3").encode()
        }
        fuzz(listOf(EadItem.encode(ead), EadItem.encode(listOf(EadItem.padding(), EadItem(1)))), random) {
            Plaintext4.encode(Plaintext4.decode(it))
        }
        val errors = listOf(
            EdhocError.unspecified("Something went wrong"),
            EdhocError.wrongSelectedCipherSuite(listOf(0)),
            EdhocError.wrongSelectedCipherSuite(listOf(2, 3, 24)),
            EdhocError.unknownCredentialReferenced(),
        )
        fuzz(errors.map { it.encode() }, random) { EdhocError.decode(it).encode() }
        fuzz(listOf(ByteArray(40) { it.toByte() }, ByteArray(300)).map(SingleByteStringMessage::encode), random) {
            SingleByteStringMessage.encode(SingleByteStringMessage.decode(it, "message_3"))
        }
    }

    /** Every form ID_CRED_x takes in a plaintext (RFC 9528 §3.5.3) means what was sent. */
    @Test
    fun rfc9528Section3_5_3CredentialIdentifiersKeepTheirMeaning() {
        for (identifier in identifiers()) {
            val decoded = CredentialIdentifier.decodeFromPlaintext(identifier.encodeForPlaintext(), "PLAINTEXT_2")
            assertEquals(identifier, decoded)
            assertEquals(identifier::class, decoded::class)
            assertContentEquals(identifier.encoded, decoded.encoded)
            assertEquals(identifier.isByValue, decoded.isByValue)
        }
        // Each byte string is a 'kid' of its own, whichever of the two compact forms it takes.
        val encodings = (0..0xFF).map {
            CredentialIdentifier.KeyId(byteArrayOf(it.toByte())).encodeForPlaintext().toHex()
        }
        assertEquals(256, encodings.toSet().size)
        for (value in 0..0xFF) {
            val identifier = CredentialIdentifier.decodeFromPlaintext(encodings[value].hex(), "PLAINTEXT_2")
            assertContentEquals(byteArrayOf(value.toByte()), (identifier as CredentialIdentifier.KeyId).kid)
        }
    }

    private fun identifiers(): List<CredentialIdentifier> {
        val key = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, ByteArray(32) { 9 }, kid = byteArrayOf(1))
        return listOf(
            CredentialIdentifier.KeyId(byteArrayOf(0x2b)),
            CredentialIdentifier.KeyId(byteArrayOf(0x18)),
            CredentialIdentifier.KeyId(byteArrayOf()),
            CredentialIdentifier.X509Thumbprint(CredentialIdentifier.SHA_256_64, ByteArray(8) { 4 }),
            CredentialIdentifier.X509Chain(listOf(ByteArray(30) { 0x30 })),
            CredentialIdentifier.X509Chain(listOf(ByteArray(30) { 0x30 }, ByteArray(20) { 0x31 })),
            CredentialIdentifier.Kccs(CwtClaimsSet("client", key)),
            CredentialIdentifier.Kcwt(
                CborArray(
                    CborBytes(byteArrayOf()), CborMap(), CborBytes(CwtClaimsSet("client", key).encoded),
                    CborBytes(ByteArray(64)),
                ).encode(),
            ),
        )
    }

    /** Mutates each of [seeds]: [decodeAndEncode] gives the same bytes back or throws an [EdhocException]. */
    private fun fuzz(seeds: List<ByteArray>, random: Random, decodeAndEncode: (ByteArray) -> ByteArray) {
        for (seed in seeds) assertContentEquals(seed, decodeAndEncode(seed), "the seed itself")
        var accepted = 0
        repeat(ITERATIONS) { round ->
            val input = ByteMutator.mutate(seeds[round % seeds.size], random)
            val encoded = try {
                decodeAndEncode(input)
            } catch (_: EdhocException) {
                return@repeat
            } catch (e: Throwable) {
                fail("Unexpected ${e::class.simpleName} for ${input.toHex()}: $e")
            }
            accepted++
            assertContentEquals(input, encoded, "another encoding was accepted: ${input.toHex()}")
        }
        assertTrue(accepted in 1 until ITERATIONS, "both kinds are covered: $accepted of $ITERATIONS accepted")
    }

    private fun change(message: ByteArray, random: Random): ByteArray {
        while (true) {
            val mutated = ByteMutator.mutate(message, random)
            if (!mutated.contentEquals(message)) return mutated
        }
    }

    private suspend fun expectFailure(label: String, input: ByteArray, block: suspend () -> Unit) {
        try {
            block()
        } catch (_: EdhocException) {
            return
        } catch (e: Throwable) {
            fail("$label: unexpected ${e::class.simpleName} for ${input.toHex()}: $e")
        }
        fail("$label: a changed message was accepted: ${input.toHex()}")
    }

    private fun assertAborted(phase: EdhocPhase, session: EdhocSession?, label: String) {
        assertEquals(EdhocPhase.ABORTED, phase, label)
        assertNull(session, label)
    }

    private companion object {
        const val ITERATIONS = 2_000
    }
}
