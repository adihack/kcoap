@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.kcoap.crypto.keystore

import dev.kcoap.common.KcoapException
import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import kotlin.coroutines.cancellation.CancellationException
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

/**
 * A private key that WebCrypto holds, in browsers and Node.js: a `CryptoKey`. One that is not extractable computes, but
 * no script, not even the page's own, reads it. A browser keeps it across visits when the application puts [key] into
 * IndexedDB, which stores a `CryptoKey` as it is:
 *
 * ```
 * // The first visit
 * val keys = WebCryptoPrivateKey.generateForSigning(SignatureAlgorithm.ES256)
 * save((keys.privateKey as WebCryptoPrivateKey).key, keys.publicKey)      // the application's IndexedDB code
 *
 * // Later visits
 * val (key, publicKey) = restore()
 * val keys = KeyPair(publicKey, WebCryptoPrivateKey(key))
 * ```
 *
 * A script that got into the page can still use the key for as long as it runs there; it cannot take it along.
 *
 * ES256, ES384 and Ed25519 sign, and P-256, P-384 and X25519 agree, as far as the browser has them. The key needs the
 * usage `sign`, or `deriveBits` for static Diffie-Hellman.
 *
 * @property key a `CryptoKey` whose `type` is `private`.
 * @throws IllegalArgumentException when [key] is anything else, or of a kind that kcoap does not know, such as RSA.
 */
public class WebCryptoPrivateKey(public val key: JsAny) : StoredPrivateKey(typeOf(key)) {

    override suspend fun sign(algorithm: SignatureAlgorithm, data: ByteArray): ByteArray =
        ask("sign with $algorithm") { WebCrypto.sign(signing(algorithm), key, data) }

    override suspend fun keyAgreement(peerPublicKey: ByteArray): ByteArray = ask("agree on a secret") {
        WebCrypto.agree(curveOf(type), key, peerPublicKey)
    }

    public companion object {
        /**
         * A new key pair for [algorithm] whose private key is not extractable: for EDHOC's method 0, and for DTLS.
         *
         * @throws IllegalArgumentException when [algorithm] is not ES256, ES384 or Ed25519.
         * @throws StoredKeyException when the browser does not have the algorithm, or the page is not in a secure context
         *   (https, or localhost), without which there is no WebCrypto.
         */
        @Throws(KcoapException::class, CancellationException::class)
        public suspend fun generateForSigning(algorithm: SignatureAlgorithm): KeyPair =
            generate(signing(algorithm), "sign", "verify")

        /**
         * A new key pair of [curve] whose private key is not extractable: for EDHOC's static Diffie-Hellman methods.
         *
         * @throws IllegalArgumentException when [curve] is not P-256, P-384 or X25519.
         * @throws StoredKeyException as [generateForSigning].
         */
        @Throws(KcoapException::class, CancellationException::class)
        public suspend fun generateForKeyAgreement(curve: EcdhCurve): KeyPair =
            generate(curveOf(curve.keyType), "deriveBits", null)

        private suspend fun generate(algorithm: WebAlgorithm, privateUsage: String, publicUsage: String?): KeyPair =
            ask("generate a key") {
                val (key, publicKey) = WebCrypto.generate(algorithm, privateUsage, publicUsage)
                KeyPair(publicKey, WebCryptoPrivateKey(key))
            }

        /** Runs [block]; what WebCrypto throws or rejects with is the cause of a [StoredKeyException]. */
        private suspend fun <T> ask(what: String, block: suspend () -> T): T = try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            throw StoredKeyException("WebCrypto did not $what: $e", e)
        }
    }
}

/** An algorithm as WebCrypto names it, with the curve if the name leaves it open. */
internal class WebAlgorithm(
    val name: String,
    val namedCurve: String?,
    val hash: String? = null,
    val secretBits: Int = 0,
)

private val SIGNING = mapOf(
    SignatureAlgorithm.ES256 to WebAlgorithm("ECDSA", "P-256", hash = "SHA-256"),
    SignatureAlgorithm.ES384 to WebAlgorithm("ECDSA", "P-384", hash = "SHA-384"),
    SignatureAlgorithm.EDDSA to WebAlgorithm("Ed25519", null),
)

private val CURVES = mapOf(
    KeyType.P256 to WebAlgorithm("ECDH", "P-256", secretBits = 256),
    KeyType.P384 to WebAlgorithm("ECDH", "P-384", secretBits = 384),
    KeyType.X25519 to WebAlgorithm("X25519", null, secretBits = 256),
)

private fun signing(algorithm: SignatureAlgorithm): WebAlgorithm =
    requireNotNull(SIGNING[algorithm]) { "WebCrypto keys do not sign with $algorithm" }

private fun curveOf(type: KeyType): WebAlgorithm =
    requireNotNull(CURVES[type]) { "WebCrypto has no secrets of $type keys" }

private fun typeOf(key: JsAny): KeyType {
    require(WebCrypto.kindOf(key) == "private") { "Not the CryptoKey of a private key" }
    val name = WebCrypto.algorithmOf(key)
    val curve = WebCrypto.curveOf(key)
    val type = SIGNING.entries.firstOrNull { it.value.name == name && it.value.namedCurve == curve }?.key?.keyType
        ?: CURVES.entries.firstOrNull { it.value.name == name && it.value.namedCurve == curve }?.key
    return requireNotNull(type) { "kcoap has no use for a key of $name${curve?.let { " on $it" }.orEmpty()}" }
}
