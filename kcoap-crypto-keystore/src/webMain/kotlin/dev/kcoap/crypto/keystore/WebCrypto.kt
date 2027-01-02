@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.kcoap.crypto.keystore

import kotlinx.coroutines.await
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.Promise
import kotlin.js.js

/** The few calls of the Web Cryptography API that a stored key needs, the same for JavaScript and Wasm. */
internal object WebCrypto {
    suspend fun sign(algorithm: WebAlgorithm, key: JsAny, data: ByteArray): ByteArray =
        bytesOf(subtleSign(algorithm.name, algorithm.hash, key, arrayOf(data)).await())

    suspend fun agree(curve: WebAlgorithm, key: JsAny, peerPublicKey: ByteArray): ByteArray {
        val peer: JsAny = importPublicKey(curve.name, curve.namedCurve, arrayOf(peerPublicKey)).await()
        return bytesOf(deriveBits(curve.name, peer, key, curve.secretBits).await())
    }

    /** The private `CryptoKey`, and the raw public key. */
    suspend fun generate(algorithm: WebAlgorithm, privateUsage: String, publicUsage: String?): Pair<JsAny, ByteArray> {
        val pair: JsAny = generateKey(algorithm.name, algorithm.namedCurve, privateUsage, publicUsage).await()
        return privateKeyOf(pair) to bytesOf(exportPublicKey(pair).await())
    }

    /** `private`, `public` or `secret` for a `CryptoKey`, null for anything else. */
    fun kindOf(key: JsAny): String? = typeOfKey(key)

    fun algorithmOf(key: JsAny): String? = algorithmName(key)

    fun curveOf(key: JsAny): String? = curveName(key)

    private fun arrayOf(bytes: ByteArray): JsAny {
        val array = newArray(bytes.size)
        for (index in bytes.indices) setByte(array, index, bytes[index].toInt())
        return array
    }

    private fun bytesOf(buffer: JsAny): ByteArray {
        val view = viewOf(buffer)
        return ByteArray(sizeOf(view)) { byteAt(view, it).toByte() }
    }
}

// One expression each, since Wasm wants every js(...) as the whole body of a top-level function.

private fun newArray(size: Int): JsAny = js("new Uint8Array(size)")

private fun setByte(array: JsAny, index: Int, value: Int): Unit = js("{ array[index] = value; }")

private fun viewOf(buffer: JsAny): JsAny = js("new Uint8Array(buffer)")

private fun sizeOf(array: JsAny): Int = js("array.length")

private fun byteAt(array: JsAny, index: Int): Int = js("array[index]")

private fun typeOfKey(key: JsAny): String? = js("(key.algorithm && typeof key.type === 'string') ? key.type : null")

private fun algorithmName(key: JsAny): String? = js("key.algorithm.name || null")

private fun curveName(key: JsAny): String? = js("key.algorithm.namedCurve || null")

private fun subtleSign(name: String, hash: String?, key: JsAny, data: JsAny): Promise<JsAny> =
    js("globalThis.crypto.subtle.sign(hash ? { name: name, hash: hash } : { name: name }, key, data)")

private fun importPublicKey(name: String, curve: String?, raw: JsAny): Promise<JsAny> =
    js(
        "globalThis.crypto.subtle.importKey('raw', raw, curve ? { name: name, namedCurve: curve } : { name: name }, " +
            "false, [])",
    )

private fun deriveBits(name: String, peer: JsAny, key: JsAny, bits: Int): Promise<JsAny> =
    js("globalThis.crypto.subtle.deriveBits({ name: name, public: peer }, key, bits)")

private fun generateKey(name: String, curve: String?, privateUsage: String, publicUsage: String?): Promise<JsAny> =
    js(
        "globalThis.crypto.subtle.generateKey(curve ? { name: name, namedCurve: curve } : { name: name }, false, " +
            "publicUsage ? [privateUsage, publicUsage] : [privateUsage])",
    )

private fun exportPublicKey(pair: JsAny): Promise<JsAny> =
    js("globalThis.crypto.subtle.exportKey('raw', pair.publicKey)")

private fun privateKeyOf(pair: JsAny): JsAny = js("pair.privateKey")
