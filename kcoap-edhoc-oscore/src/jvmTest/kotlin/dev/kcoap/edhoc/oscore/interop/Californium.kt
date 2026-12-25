package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.toCbor
import dev.kcoap.edhoc.AuthenticationKind
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.EdhocMethod
import java.io.File
import kotlin.time.Duration.Companion.seconds

/**
 * Eclipse Californium (Java) with the EDHOC of its `edhoc` branch, from the `kcoap/californium` image
 * (`interop/californium/Dockerfile`): the server and client of `interop/californium/peer/Peer.java`. It has every
 * method, the cipher suites 0 to 3, and CCS and X.509 credentials, named or sent.
 */
internal object Californium {
    /** The image to run; `KCOAP_CALIFORNIUM_IMAGE` selects another build. */
    val IMAGE: String = System.getenv("KCOAP_CALIFORNIUM_IMAGE") ?: "kcoap/californium:fbc0c39"

    /** Starts the server with [config] on 127.0.0.1:[port], and suspends until it is up. */
    suspend fun startServer(conf: File, port: Int, config: CborMap): Container =
        Container.start(IMAGE, conf, "server", "$port", write(conf, "server", config)).ready()

    /** Runs EDHOC with [base] and then [steps], such as `GET hello`, under the context it derived. */
    fun client(conf: File, base: String, config: CborMap, vararg steps: String): PeerRun =
        PeerRun.of(
            Container.run(IMAGE, conf, "client", base, write(conf, "client", config), *steps, limit = 90.seconds),
            steps.size,
        )

    /**
     * The configuration of either side: its own identity [own], and the one it trusts, [peer]. The client sends
     * message_3 with its first request when [usesCombinedRequest] (RFC 9668). With [message4] the server sends
     * message_4 and the client waits for it.
     */
    fun config(
        method: EdhocMethod,
        suites: List<CipherSuite>,
        own: PeerIdentity,
        peer: PeerIdentity,
        usesCombinedRequest: Boolean = true,
        message4: Boolean = false,
    ): CborMap = textMap(
        "method" to method.value.toCbor(),
        "suites" to CborArray(suites.map { it.value.toCbor() }),
        "combined" to usesCombinedRequest.toCbor(),
        "message4" to message4.toCbor(),
        "own" to identity(own, "d" to own.secret.toCbor()),
        "peer" to identity(peer),
    )

    private fun identity(identity: PeerIdentity, vararg more: Pair<String, CborValue>): CborMap = textMap(
        "usage" to (if (identity.local.authentication == AuthenticationKind.SIGNATURE) 0 else 1).toCbor(),
        "curve" to checkNotNull(identity.key.curve).value.toCbor(),
        "x" to identity.key.x.toCbor(),
        *listOfNotNull(identity.key.y?.let { "y" to it.toCbor() }).toTypedArray(),
        "cred" to identity.credential.encoded.toCbor(),
        "ids" to CborArray(identity.identifiers.map { it.header }),
        *more,
    )

    private fun write(conf: File, side: String, config: CborMap): String {
        File(conf, "$side.cbor").writeBytes(Cbor.encode(config))
        return "/conf/$side.cbor"
    }
}
