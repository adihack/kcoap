package dev.kcoap.edhoc

import dev.kcoap.common.toHex
import dev.kcoap.crypto.CertificateRefusal
import dev.kcoap.crypto.CertificateValidator
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.x509.CertificateFields
import dev.kcoap.crypto.x509.ExpectedIdentity
import dev.kcoap.crypto.x509.KeyPurpose
import dev.kcoap.crypto.x509.TestCertificates.oid
import dev.kcoap.crypto.x509.TestCertificates.sequence
import dev.kcoap.crypto.x509.TestCertificates.tlv
import dev.kcoap.crypto.x509.TestIssuer
import dev.kcoap.crypto.x509.TestIssuer.Companion.DIGITAL_SIGNATURE
import dev.kcoap.crypto.x509.TestIssuer.Companion.KEY_AGREEMENT
import dev.kcoap.crypto.x509.TestIssuer.Companion.alternativeNames
import dev.kcoap.crypto.x509.TestIssuer.Companion.basicConstraints
import dev.kcoap.crypto.x509.TestIssuer.Companion.dnsName
import dev.kcoap.crypto.x509.TestIssuer.Companion.extendedKeyUsage
import dev.kcoap.crypto.x509.TestIssuer.Companion.extension
import dev.kcoap.crypto.x509.TestIssuer.Companion.keyUsage
import dev.kcoap.crypto.x509.X509Certificate
import dev.kcoap.crypto.x509.X509PathValidator
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * EDHOC between peers that know each other only by an authority they both trust (RFC 9528 §3.5.3, `x5chain` and `x5t`),
 * with real certificates and [X509PathValidator] on both sides.
 */
class CertificateHandshakeTest {
    private val backend = DefaultCryptoBackend()

    private val clock = object : Clock {
        override fun now(): Instant = Instant.parse("2026-12-25T02:00:00Z")
    }

    /** A root both sides trust and the authority below it, whose certificate the peers send along. */
    private class Fleet(val root: TestIssuer, val authority: TestIssuer)

    private suspend fun fleet(change: CertificateFields.() -> Unit = {}): Fleet {
        val root = TestIssuer.root(backend, "Fleet Root", change = change)
        return Fleet(root, root.authority("Fleet Authority", change = change))
    }

    /** A peer with a certificate for [name], sent as `x5chain` or, with [byReference], as `x5t`. */
    private suspend fun Fleet.peer(
        name: String,
        kind: AuthenticationKind,
        suite: CipherSuite,
        byReference: Boolean = false,
        change: CertificateFields.() -> Unit = {},
    ): Pair<LocalCredential, List<ByteArray>> {
        val keys = backend.generateKeyPair(Fixtures.keyTypeFor(kind, suite))
        val certificate = authority.issue(name, keys) {
            extensions[0] = keyUsage(if (kind == AuthenticationKind.SIGNATURE) DIGITAL_SIGNATURE else KEY_AGREEMENT)
            extensions += alternativeNames(dnsName(name))
            change()
        }
        val chain = listOf(certificate, authority.certificate)
        val identifier = when {
            byReference -> CredentialIdentifier.x509Thumbprint(backend, certificate)
            else -> CredentialIdentifier.X509Chain(chain)
        }
        return LocalCredential(AuthenticationCredential.x509(certificate), identifier, keys.privateKey, kind) to chain
    }

    private fun Fleet.validator(name: String, crypto: CryptoBackend = backend) = X509PathValidator(
        crypto, listOf(X509Certificate.parse(root.certificate)), ExpectedIdentity.dnsName(name), clock = clock,
    )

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

    private fun trusting(validator: CertificateValidator, chains: List<List<ByteArray>> = emptyList()) =
        TrustedCredentials(backend, emptyList(), validator, chains)

    /** A device whose identity is an attribute of its maker, and neither in the commonName nor in the subjectAltName. */
    @Test
    fun theIdentityOfAPeerMayBeInAnAttributeOfItsSubject() = runTest {
        val deviceId = "1.3.6.1.4.1.37244.1.1"
        val fleet = fleet()
        val suite = CipherSuite.SUITE_2
        val method = EdhocMethod.SIGNATURE_SIGNATURE
        val (device, _) = fleet.peer("unused", AuthenticationKind.SIGNATURE, suite) {
            val value = tlv(0x0C, "device-7".encodeToByteArray())
            subject = sequence(tlv(0x31, sequence(oid("2b0601040182a27c0101"), value)))
            extensions.removeAt(extensions.lastIndex)
        }
        val (gateway, _) = fleet.peer("gateway.example", AuthenticationKind.SIGNATURE, suite)
        suspend fun handshake(expected: String) = Fixtures.handshake(
            backend,
            configs(
                method, suite, device, gateway,
                trusting(fleet.validator("gateway.example")),
                trusting(
                    X509PathValidator(
                        backend,
                        listOf(X509Certificate.parse(fleet.root.certificate)),
                        { it.subjectAttribute(deviceId) == expected },
                        clock = clock,
                    ),
                ),
            ),
        )

        val seen = handshake("device-7").responderSession.peerCredential.certificate!!
        assertEquals("device-7", seen.subjectAttribute(deviceId))
        assertNull(seen.subjectCommonName)
        assertFailsWith<EdhocException> { handshake("device-8") }
    }

    /** With signatures and with static Diffie-Hellman keys, on every curve, by value and by thumbprint. */
    @Test
    fun peersOfOneAuthorityAuthenticateEachOther() = runTest {
        val fleet = fleet()
        var handshakes = 0
        for (method in EdhocMethod.entries) {
            val runnable = Fixtures.registeredSuitesRunBy(backend, method)
            for (suite in listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_2, CipherSuite.SUITE_24)) {
                if (suite !in runnable) continue
                for (byReference in listOf(false, true)) {
                    val label = "$method, suite ${suite.value}, by reference: $byReference"
                    val (device, deviceChain) =
                        fleet.peer("device.example", method.initiatorAuthentication, suite, byReference)
                    val (gateway, gatewayChain) =
                        fleet.peer("gateway.example", method.responderAuthentication, suite, byReference)
                    val chains = if (byReference) listOf(deviceChain, gatewayChain) else emptyList()
                    val done = Fixtures.handshake(
                        backend,
                        configs(
                            method, suite, device, gateway,
                            trusting(fleet.validator("gateway.example"), chains),
                            trusting(fleet.validator("device.example"), chains),
                        ),
                    )
                    assertContentEquals(done.initiatorSession.prkOut(), done.responderSession.prkOut(), label)
                    assertEquals(gateway.credential, done.initiatorSession.peerCredential, label)
                    val seen = done.responderSession.peerCredential.certificate
                    assertEquals("device.example", seen?.subjectCommonName, label)
                    handshakes++
                }
            }
        }
        // Suites 2 and 24 need only P-256 and P-384, which every platform has.
        assertTrue(handshakes >= EdhocMethod.entries.size * 2 * 2, "$handshakes handshakes")
    }

    /**
     * One chain for every reason to refuse one, in both roles. The peer is always told the same, and this side's log the
     * reason (RFC 9528 §9.7).
     */
    @Test
    fun aRefusedChainEndsTheHandshake() = runTest {
        val fleet = fleet()
        val method = EdhocMethod.SIGNATURE_SIGNATURE
        val suite = CipherSuite.SUITE_2
        class Case(
            val detail: String,
            val change: CertificateFields.() -> Unit = {},
            val chain: (List<ByteArray>) -> List<ByteArray> = { it },
        )

        val stranger = TestIssuer.root(backend, "Another Root")
        val cases = mapOf(
            CertificateRefusal.UNREADABLE to Case("Certificate 1 cannot be read", chain = { listOf(it[0], it[1] + 0) }),
            CertificateRefusal.UNSUPPORTED to
                Case("critical extension", change = {
                    extensions += extension("2a03", ByteArray(0), isCritical = true)
                }),
            CertificateRefusal.CHAIN to Case("not the issuer", chain = { it + stranger.certificate }),
            CertificateRefusal.UNTRUSTED to Case("no trust anchor", chain = { it.take(1) }),
            CertificateRefusal.SIGNATURE to Case("does not verify", change = {
                signature = { it.copyOf().also { value -> value.flip(value.size - 1) } }
            }),
            CertificateRefusal.VALIDITY to Case("expired", change = {
                notAfter = TestCertificates.utcTime("261225015959Z")
            }),
            CertificateRefusal.CONSTRAINTS to
                Case("own certificate", change = { extensions += basicConstraints(true) }),
            CertificateRefusal.USAGE to
                Case("only for", change = { extensions += extendedKeyUsage(TestIssuer.CLIENT_AUTH) }),
            CertificateRefusal.IDENTITY to
                Case("expected peer", change = { extensions[1] = alternativeNames(dnsName("other.example")) }),
        )
        val reasons = CertificateRefusal.entries - CertificateRefusal.OTHER
        assertEquals(reasons, cases.keys.sorted(), "a case for every reason")
        for ((reason, case) in cases) {
            for (isInitiator in listOf(true, false)) {
                val label = "$reason, refused by the ${if (isInitiator) "Responder" else "Initiator"}"
                val (good, _) = fleet.peer("good.example", AuthenticationKind.SIGNATURE, suite)
                val (peer, chain) =
                    fleet.peer("peer.example", AuthenticationKind.SIGNATURE, suite, change = case.change)
                val sent = LocalCredential(
                    peer.credential, CredentialIdentifier.X509Chain(case.chain(chain)), peer.privateKey,
                    peer.authentication,
                )
                val goodTrust = trusting(fleet.validator("good.example"))
                val peerTrust = trusting(fleet.validator("peer.example"))
                val configs = if (isInitiator) {
                    configs(method, suite, sent, good, goodTrust, peerTrust)
                } else {
                    configs(method, suite, good, sent, peerTrust, goodTrust)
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
                val message = failure.message!!
                assertTrue(message.startsWith("Certificate chain not trusted: "), "$label: $message")
                assertTrue(case.detail in message, "$label: $message")
                val answer = EdhocException.authenticationFailed("any other reason").error
                assertEquals(answer, failure.error, label)
                assertEquals(answer.encode().toHex(), failure.errorMessage!!.toHex(), label)
                assertEquals(EdhocPhase.ABORTED, if (isInitiator) responder.phase else initiator.phase, label)
                assertNull(if (isInitiator) responder.session else initiator.session, label)
            }
        }
    }

    /** RFC 9528 Appendix D.1: the keyUsage binds the peer, and this side refuses its own certificate beforehand. */
    @Test
    fun aCertificateAuthenticatesOnlyAsItsKeyUsageAllows() = runTest {
        val fleet = fleet()
        val keys = backend.generateKeyPair(KeyType.P256)
        val usages =
            mapOf(AuthenticationKind.SIGNATURE to DIGITAL_SIGNATURE, AuthenticationKind.STATIC_DH to KEY_AGREEMENT)
        for ((kind, usage) in usages) {
            val certificate = fleet.authority.issue("device.example", keys) { extensions[0] = keyUsage(usage) }
            val identifier = CredentialIdentifier.X509Chain(listOf(certificate, fleet.authority.certificate))
            val credential = AuthenticationCredential.x509(certificate)
            LocalCredential(credential, identifier, keys.privateKey, kind)
            val otherKind = usages.keys.single { it != kind }
            val mistake = assertFailsWith<IllegalArgumentException> {
                LocalCredential(credential, identifier, keys.privateKey, otherKind)
            }
            assertTrue("keyUsage" in mistake.message!!, mistake.message)
            // The chain is fine, and still not for this method.
            val trust = TrustedCredentials(
                backend, emptyList(),
                X509PathValidator(
                    backend, listOf(X509Certificate.parse(fleet.root.certificate)),
                    ExpectedIdentity.commonName("device.example"), clock = clock,
                ),
            )
            assertEquals(listOf(credential), Handshake.resolvePeer(trust, identifier, kind, CipherSuite.SUITE_2))
            val refused = assertFailsWith<EdhocException> {
                Handshake.resolvePeer(trust, identifier, otherKind, CipherSuite.SUITE_2)
            }
            val reason = "The key of the peer credential, or its keyUsage, key_ops or alg, does not allow $otherKind"
            assertEquals(reason, refused.message)
            assertEquals("Authentication failed", refused.error.diagnostic)
        }
    }

    /** What a peer names by its thumbprint is known here, and trusted only if the validator says so. */
    @Test
    fun knownChainsAreValidatedAtEveryUse() = runTest {
        val fleet = fleet()
        val (device, chain) =
            fleet.peer("device.example", AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2, byReference = true)
        val expected = fleet.validator("device.example")
        assertEquals(
            listOf(device.credential), trusting(expected, listOf(chain)).resolve(device.identifier),
        )
        val refused = assertFailsWith<EdhocException> {
            trusting(fleet.validator("other.example"), listOf(chain)).resolve(device.identifier)
        }
        assertEquals("Authentication failed", refused.error.diagnostic)
        assertEquals(emptyList(), trusting(expected).resolve(device.identifier), "not known")
        // A pinned certificate needs no validator, and no authority.
        val pinned = TrustedCredentials(backend, listOf(device.credential), fleet.validator("other.example"))
        assertEquals(listOf(device.credential), pinned.resolve(device.identifier))
        assertEquals(listOf(device.credential), pinned.resolve(CredentialIdentifier.X509Chain(chain)))
        // The caller's lists are copied.
        val mine = chain.map { it.copyOf() }
        val resolver = trusting(expected, listOf(mine))
        mine.forEach { it.fill(0) }
        assertEquals(listOf(device.credential), resolver.resolve(device.identifier))
        assertFailsWith<IllegalArgumentException> { TrustedCredentials(backend, emptyList(), null, listOf(chain)) }
        assertFailsWith<IllegalArgumentException> { trusting(expected, listOf(emptyList())) }
    }

    /** An identifier picks one of the chains this side knows, however many of them the validator would trust. */
    @Test
    fun aThumbprintNamesOneOfTheKnownChains() = runTest {
        val fleet = fleet()
        val validated = mutableListOf<List<ByteArray>>()
        val everyDevice = X509PathValidator(
            backend, listOf(X509Certificate.parse(fleet.root.certificate)), ExpectedIdentity.NotChecked, clock = clock,
        )
        val validator = CertificateValidator { chain -> everyDevice.validate(chain).also { validated += chain } }
        val peers = listOf("one.example", "two.example", "three.example").map { name ->
            fleet.peer(name, AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2, byReference = true)
        }
        val resolver = trusting(validator, peers.take(2).map { (_, chain) -> chain })
        for ((peer, chain) in peers.take(2)) {
            assertEquals(listOf(peer.credential), resolver.resolve(peer.identifier))
            assertContentEquals(chain.first(), validated.single().first())
            validated.clear()
        }
        assertEquals(emptyList(), resolver.resolve(peers.last().first.identifier))
        assertEquals(emptyList(), validated)
    }

    /** A validator of the application's own may fail, or answer for a certificate that nobody showed it. */
    @Test
    fun aValidatorThatMisbehavesIsNoTrust() = runTest {
        val fleet = fleet()
        val (device, chain) = fleet.peer("device.example", AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2)
        val (other, _) = fleet.peer("other.example", AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2)
        val otherChain = listOf(other.credential.certificate!!.encoded, chain[1])
        val confused = trusting(CertificateValidator { fleet.validator("other.example").validate(otherChain) })
        val refused = assertFailsWith<EdhocException> { confused.resolve(device.identifier) }
        assertEquals("The certificate validator answered for another certificate", refused.message)
        assertEquals("Authentication failed", refused.error.diagnostic)

        val broken = trusting(CertificateValidator { throw IllegalStateException("no database") })
        val (gateway, _) = fleet.peer("gateway.example", AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2)
        val configs = configs(
            EdhocMethod.SIGNATURE_SIGNATURE, CipherSuite.SUITE_2, device, gateway,
            trusting(fleet.validator("gateway.example")), broken,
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

    /** The example of the README, "Certificates: trust and authorization". */
    @Test
    fun readmeExample() = runTest {
        // The example takes the system's clock, so its certificates never expire.
        val endless: CertificateFields.() -> Unit = { notAfter = TestCertificates.generalizedTime("99991231235959Z") }
        val fleet = fleet(endless)
        val crypto = backend
        val fleetRootDer = fleet.root.certificate
        val (gateway, _) =
            fleet.peer("gateway.example.com", AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2, change = endless)

        val validator = X509PathValidator(
            crypto = crypto,
            trustAnchors = listOf(X509Certificate.parse(fleetRootDer)),
            identity = ExpectedIdentity.dnsName("gateway.example.com"),
        )
        val trusted = TrustedCredentials(crypto, credentials = emptyList(), certificateValidator = validator)
        assertEquals(listOf(gateway.credential), trusted.resolve(gateway.identifier))

        // And a server with many clients, which looks at the names itself.
        val revokedSerialNumbers = setOf("4D:02")
        val devices = X509PathValidator(
            crypto = crypto,
            trustAnchors = listOf(X509Certificate.parse(fleetRootDer)),
            identity = ExpectedIdentity { certificate ->
                certificate.subjectCommonName.orEmpty().startsWith("device-") &&
                    revokedSerialNumbers.none { certificate.hasSerialNumber(it) }
            },
            purposes = setOf(KeyPurpose.CLIENT_AUTH),
            clock = clock,
        )
        val (device, _) = fleet.peer("device-7", AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2)
        assertEquals(listOf(device.credential), trusting(devices).resolve(device.identifier))
        val (revoked, _) = fleet.peer("device-8", AuthenticationKind.SIGNATURE, CipherSuite.SUITE_2) {
            serialNumber = byteArrayOf(2, 2, 0x4d, 2)
        }
        assertFailsWith<EdhocException> { trusting(devices).resolve(revoked.identifier) }
    }

    private fun ByteArray.flip(index: Int) {
        this[index] = (this[index].toInt() xor 1).toByte()
    }
}
