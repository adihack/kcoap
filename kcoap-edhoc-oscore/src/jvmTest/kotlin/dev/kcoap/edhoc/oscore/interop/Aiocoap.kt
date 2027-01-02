package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborInt
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborText
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.toHex
import java.io.File
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.DurationUnit

/**
 * aiocoap 0.4.18 (Python), whose EDHOC is lakers 0.6.2 (Rust), from the `kcoap/aiocoap` image
 * (`interop/aiocoap/Dockerfile`): its server and its client, as `interop/aiocoap/peer/` runs them.
 *
 * lakers has method 3 with cipher suite 2 only, and CCS credentials, named by `kid` or sent by value. By chance aiocoap
 * adds EAD items that mean nothing; its programs here do it only when a test asks for them (`peer/grease.py`).
 */
internal object Aiocoap {
    /** The image to run; `KCOAP_AIOCOAP_IMAGE` selects another build. */
    val IMAGE: String = System.getenv("KCOAP_AIOCOAP_IMAGE") ?: "kcoap/aiocoap:0.4.18"

    /** The name `/whoami` of [startServer] gives the client that [serverCredentials] knows. */
    const val CLIENT_NAME: String = ":kcoap-client"

    /**
     * Starts `server.py` on 127.0.0.1:[port], and suspends until it is up. [ackTimeout] is its ACK_TIMEOUT. With [grease]
     * each of its EDHOC messages has an EAD item of so many bytes that means nothing.
     */
    suspend fun startServer(
        conf: File,
        port: Int,
        credentials: CborMap? = null,
        isProtected: Boolean = false,
        ackTimeout: Duration = 2.seconds,
        grease: Int? = null,
    ): Container {
        val arguments = listOf("--port", "$port", "--ack-timeout", ackTimeout.inSeconds()) +
            credentialArguments(conf, "server", credentials) + greaseArguments(grease) +
            if (isProtected) listOf("--protected") else emptyList()
        return Container.start(IMAGE, conf, "server", *arguments.toTypedArray()).ready()
    }

    /**
     * Runs `client.py` against [base] with [steps], such as `GET hello`, one after the other from one endpoint. With
     * [keepsContext] it uses the first EDHOC context for all of them, instead of a new one for each. [ackTimeout] and
     * [grease] are as for [startServer].
     */
    fun client(
        conf: File,
        base: String,
        vararg steps: String,
        credentials: CborMap? = null,
        keepsContext: Boolean = false,
        stepLimit: Duration = 30.seconds,
        ackTimeout: Duration = 2.seconds,
        grease: Int? = null,
    ): PeerRun {
        val arguments = credentialArguments(conf, "client", credentials) +
            (if (keepsContext) listOf("--keep-context") else emptyList()) + greaseArguments(grease) +
            listOf("--timeout", stepLimit.inSeconds(), "--ack-timeout", ackTimeout.inSeconds(), base) + steps
        val limit = stepLimit * steps.size + 60.seconds
        return PeerRun.of(Container.run(IMAGE, conf, "client", *arguments.toTypedArray(), limit = limit), steps.size)
    }

    private fun Duration.inSeconds(): String = "${toDouble(DurationUnit.SECONDS)}"

    private fun greaseArguments(grease: Int?): List<String> =
        if (grease == null) emptyList() else listOf("--grease", "$grease")

    private fun credentialArguments(conf: File, side: String, credentials: CborMap?): List<String> {
        if (credentials == null) return emptyList()
        File(conf, "$side.cbor").writeBytes(Cbor.encode(credentials))
        return listOf("--credentials", "/conf/$side.cbor")
    }

    /** The server's credentials: itself, [own], at 127.0.0.1:[port], and the one client it knows, [peer]. */
    fun serverCredentials(port: Int, own: PeerIdentity, peer: PeerIdentity, sendsByValue: Boolean = false): CborMap {
        val client = CborMap(suiteAndMethod + ("peer_cred".toCbor() to credential(peer)))
        return textMap(
            "coap://127.0.0.1:$port/*" to edhoc(own, sendsByValue),
            CLIENT_NAME to textMap("edhoc-oscore" to client),
        )
    }

    /** The client's credentials for the server [base]: itself, [own], and the server, [peer]. */
    fun clientCredentials(
        base: String,
        own: PeerIdentity,
        peer: PeerIdentity,
        sendsByValue: Boolean = false,
        usesCombinedRequest: Boolean = true,
    ): CborMap = textMap(
        "$base/*" to edhoc(
            own, sendsByValue, "peer_cred" to credential(peer), "use_combined_edhoc" to usesCombinedRequest.toCbor(),
        ),
    )

    /**
     * An OSCORE context of aiocoap's own format, in the directory [name] of [conf], where aiocoap also keeps the
     * sequence numbers and the replay window, and the credentials entry that names it.
     */
    fun oscoreContext(
        conf: File,
        name: String,
        secret: ByteArray,
        salt: ByteArray,
        sender: ByteArray,
        recipient: ByteArray,
    ): CborMap {
        val directory = File(conf, name).apply { mkdirs() }
        File(directory, "settings.json").writeText(
            """{"sender-id_hex": "${sender.toHex()}", "recipient-id_hex": "${recipient.toHex()}"}""",
        )
        File(directory, "secret.json").writeText(
            """{"secret_hex": "${secret.toHex()}", "salt_hex": "${salt.toHex()}"}""",
        )
        return textMap("oscore" to textMap("basedir" to "/conf/$name".toCbor()))
    }

    private val suiteAndMethod: List<Pair<CborValue, CborValue>> =
        listOf("suite".toCbor() to 2.toCbor(), "method".toCbor() to 3.toCbor())

    private fun edhoc(own: PeerIdentity, sendsByValue: Boolean, vararg more: Pair<String, CborValue>): CborMap {
        // A COSE_Key: kty EC2, crv P-256 and d.
        val privateKey =
            CborMap(CborInt(1) to CborInt(2), CborInt(-1) to CborInt(1), CborInt(-4) to own.secret.toCbor())
        val entries = suiteAndMethod + listOf(
            "own_cred_style" to (if (sendsByValue) "by-value" else "by-key-id").toCbor(),
            "own_cred" to credential(own),
            "private_key" to privateKey,
            *more,
        ).map { (key, value) -> CborText(key) to value }
        return textMap("edhoc-oscore" to CborMap(entries))
    }

    /** aiocoap names a CCS as the COSE header parameter does: { 14 : CCS }. */
    private fun credential(identity: PeerIdentity): CborMap =
        CborMap(CborInt(14) to Cbor.decode(identity.credential.encoded))
}
