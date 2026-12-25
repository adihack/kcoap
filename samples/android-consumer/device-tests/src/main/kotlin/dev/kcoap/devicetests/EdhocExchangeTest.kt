package dev.kcoap.devicetests

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.LocalCredential
import dev.kcoap.edhoc.TrustedCredentials
import dev.kcoap.edhoc.oscore.CombinedRequestServer
import dev.kcoap.edhoc.oscore.EdhocClientHandshake
import dev.kcoap.edhoc.oscore.EdhocIdentity
import dev.kcoap.edhoc.oscore.EdhocResource
import dev.kcoap.edhoc.oscore.EdhocServer
import dev.kcoap.edhoc.oscore.PeerSecurity
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.transport.ktor.KtorUdpTransport
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch

/**
 * What every Android from API level 26 on can run, end to end over UDP on the loopback interface: an EDHOC handshake
 * (RFC 9528), whose message_3 rides on the first OSCORE request (RFC 9668 §3), and then Block-wise and Observe under
 * OSCORE.
 */
class EdhocExchangeTest {
    private val platform = DefaultCryptoBackend()

    @Test
    fun suite2WithTheAlgorithmsOfThePlatform() = exchange(platform, CipherSuite.SUITE_2, KeyType.P256)

    /** X25519 and Ed25519, which Bouncy Castle has where the platform lacks them. */
    @Test
    fun suite0WithBouncyCastle() = exchange(BouncyCastleCryptoBackend(platform), CipherSuite.SUITE_0, KeyType.ED25519)

    /** ChaCha20/Poly1305 too, which Android 8 and 9 lack. */
    @Test
    fun suite4WithBouncyCastle() = exchange(BouncyCastleCryptoBackend(platform), CipherSuite.SUITE_4, KeyType.ED25519)

    private fun exchange(crypto: CryptoBackend, suite: CipherSuite, keyType: KeyType) = real {
        val clientCredential = credential(crypto, keyType, "client", 1)
        val serverCredential = credential(crypto, keyType, "server", 2)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val contexts = InMemoryContextRepository()
        val edhoc = EdhocServer(
            EdhocResponderConfig(
                methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
                cipherSuites = listOf(suite),
                credentials = listOf(serverCredential),
                credentialResolver = TrustedCredentials(crypto, listOf(clientCredential.credential)),
            ).supportedBy(crypto),
            crypto,
            contexts,
        )
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val large = ByteArray(20_000) { (it * 31).toByte() }
        val config = CoapServerConfig(security = CombinedRequestServer(edhoc, OscoreServer(contexts)))
        val server = CoapServer(transport, scope, config) {
            resource(".well-known") { add(EdhocResource(edhoc)) }
            resource("who") {
                get {
                    val peer = (securityIdentity as EdhocIdentity).peerCredential
                    CoapResponse.content(peer.claimsSet?.subject.orEmpty())
                }
            }
            resource("large") {
                get { CoapResponse.content(large) }
                put { if (payload.contentEquals(large)) CoapResponse.changed() else CoapResponse(CoapCode.BAD_REQUEST) }
            }
            resource("counter") {
                observable()
                get { CoapResponse.content("tick") }
            }
        }
        val security = PeerSecurity()
        val clientConfig = CoapClientConfig { this.security = security }
        val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope, clientConfig)
        try {
            val origin = "coap://127.0.0.1:${transport.localEndpoint.port}"
            val initiator = EdhocInitiatorConfig(
                method = EdhocMethod.SIGNATURE_SIGNATURE,
                cipherSuites = listOf(suite),
                credentials = listOf(clientCredential),
                credentialResolver = TrustedCredentials(crypto, listOf(serverCredential.credential)),
            ).supportedBy(crypto)
            val handshake = EdhocClientHandshake.over(client, CoapUri.parse(origin), initiator, crypto)
            val (session, protection) = handshake.runCombined()
            security.install(client, CoapUri.parse(origin), protection)
            session.edhoc.destroy()

            assertEquals("client", client.get("$origin/who").payloadAsText())
            assertContentEquals(large, client.get("$origin/large").payload)
            assertEquals(CoapCode.CHANGED, client.put("$origin/large", large).code)
            coroutineScope {
                val counter = server.root.child("counter") as ObservableResource
                val changing = launch {
                    while (true) {
                        delay(100.milliseconds)
                        counter.notifyObservers()
                    }
                }
                val seen = client.observe("$origin/counter").take(3).toList()
                assertEquals(List(3) { "tick" }, seen.map { it.payloadAsText() })
                changing.cancel()
            }
        } finally {
            client.close()
            server.close()
            scope.cancel()
        }
    }

    private suspend fun credential(crypto: CryptoBackend, type: KeyType, subject: String, kid: Byte): LocalCredential {
        val keys = crypto.generateKeyPair(type)
        val key = if (type == KeyType.ED25519) {
            CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, keys.publicKey, kid = byteArrayOf(kid))
        } else {
            // An uncompressed SEC1 point, 04 || x || y.
            val x = keys.publicKey.copyOfRange(1, 33)
            val y = keys.publicKey.copyOfRange(33, 65)
            CoseKey(CoseKeyType.EC2, CoseCurve.P_256, x, y, kid = byteArrayOf(kid))
        }
        return LocalCredential.signature(
            AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
            CredentialIdentifier.KeyId(byteArrayOf(kid)),
            keys.privateKey,
        )
    }
}
