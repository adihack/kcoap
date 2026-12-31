package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.cbor.CborMap
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import java.io.File

/** A provisioned OSCORE context for kcoap and a foreign peer, with the Master Secret and Salt of RFC 8613 Appendix C.1. */
internal class OscorePeers(private val crypto: CryptoBackend, private val conf: File) {
    suspend fun kcoapClient(): OscoreClient = OscoreClient(context(CLIENT, SERVER))

    suspend fun kcoapServer(): OscoreServer =
        OscoreServer(InMemoryContextRepository().apply { add(context(SERVER, CLIENT)) })

    /** aiocoap's credentials for its client of the server [base]. */
    fun aiocoapClient(base: String): CborMap =
        textMap("$base/*" to Aiocoap.oscoreContext(conf, "aiocoap-client", SECRET, SALT, CLIENT, SERVER))

    /** aiocoap's credentials for its server. */
    fun aiocoapServer(): CborMap =
        textMap(Aiocoap.CLIENT_NAME to Aiocoap.oscoreContext(conf, "aiocoap-server", SECRET, SALT, SERVER, CLIENT))

    /** The option of `coap-client` for the context, with the file that keeps its sequence numbers between runs. */
    fun libcoapClient(): List<String> = listOf("-E", "${libcoap("client", CLIENT, SERVER)},/conf/client.seq")

    fun libcoapServer(): List<String> = listOf("-E", libcoap("server", SERVER, CLIENT))

    private suspend fun context(sender: ByteArray, recipient: ByteArray): SecurityContext =
        SecurityContextParameters(SECRET, sender, recipient, SALT).let {
            SecurityContext.derive(it, crypto, EphemeralSequenceNumberStore())
        }

    /** Writes a file in the format of coap-oscore-conf(5), whose last line has to end with a newline too. */
    private fun libcoap(name: String, sender: ByteArray, recipient: ByteArray): String {
        File(conf, "$name.conf").writeText(
            """
            master_secret,hex,"${SECRET.toHex()}"
            master_salt,hex,"${SALT.toHex()}"
            sender_id,hex,"${sender.toHex()}"
            recipient_id,hex,"${recipient.toHex()}"

            """.trimIndent(),
        )
        return "/conf/$name.conf"
    }

    private companion object {
        val SECRET = "0102030405060708090a0b0c0d0e0f10".hexToBytes()
        val SALT = "9e7ca92223786340".hexToBytes()
        val CLIENT = byteArrayOf(0x01)
        val SERVER = byteArrayOf(0x02)
    }
}
