@file:OptIn(ExperimentalForeignApi::class, ExperimentalNativeApi::class)

package dev.kcoap.crypto.keystore

import dev.kcoap.crypto.EcdsaSignatureCodec
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext
import platform.CoreFoundation.CFDataCreate
import platform.CoreFoundation.CFDataGetBytePtr
import platform.CoreFoundation.CFDataGetLength
import platform.CoreFoundation.CFDataRef
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFDictionaryRef
import platform.CoreFoundation.CFDictionarySetValue
import platform.CoreFoundation.CFErrorRef
import platform.CoreFoundation.CFErrorRefVar
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFRetain
import platform.CoreFoundation.CFStringRef
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRelease
import platform.Foundation.NSError
import platform.Security.SecKeyCopyExternalRepresentation
import platform.Security.SecKeyCopyKeyExchangeResult
import platform.Security.SecKeyCopyPublicKey
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyCreateWithData
import platform.Security.SecKeyRef
import platform.Security.kSecAttrKeyClass
import platform.Security.kSecAttrKeyClassPublic
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeECSECPrimeRandom
import platform.Security.kSecKeyAlgorithmECDHKeyExchangeStandard
import platform.Security.kSecKeyAlgorithmECDSASignatureMessageX962SHA256
import platform.Security.kSecKeyAlgorithmECDSASignatureMessageX962SHA384
import kotlin.experimental.ExperimentalNativeApi
import kotlin.native.ref.createCleaner

/**
 * A private key that Apple's Security framework holds: a `SecKey`, in the Secure Enclave or in the Keychain. [of] also
 * reads its public key, which a credential needs:
 *
 * ```
 * // key: what SecKeyCreateRandomKey or SecItemCopyMatching returned
 * val keys = SecKeyPrivateKey.of(key)
 * ```
 *
 * Creating and finding the key is the application's: its access control, the tag it is kept under, and whether it is in
 * the Secure Enclave (`kSecAttrTokenIDSecureEnclave`) are its decisions.
 *
 * P-256 and P-384 keys sign, with ES256 and ES384, and agree on secrets. The Secure Enclave has P-256 only, and
 * `SecKey` has no Ed25519 or X25519. A call blocks a thread of [Dispatchers.IO] for as long as it takes, which is as long
 * as the user looks at the question when the key needs a fingerprint or a face.
 *
 * The object keeps [key] alive for as long as it is used itself; the caller releases its own reference as usual.
 *
 * @param key the private key.
 * @throws IllegalArgumentException when [key] is not a P-256 or P-384 private key.
 */
public class SecKeyPrivateKey(key: SecKeyRef) : StoredPrivateKey(typeOf(publicKeyOf(key))) {
    private val key: SecKeyRef = key.also { CFRetain(it) }

    @Suppress("unused") // It releases the key once this object is gone.
    private val cleaner = createCleaner(this.key) { CFRelease(it) }

    override suspend fun sign(algorithm: SignatureAlgorithm, data: ByteArray): ByteArray = withContext(Dispatchers.IO) {
        val name = when (algorithm) {
            SignatureAlgorithm.ES256 -> kSecKeyAlgorithmECDSASignatureMessageX962SHA256
            SignatureAlgorithm.ES384 -> kSecKeyAlgorithmECDSASignatureMessageX962SHA384
            else -> throw StoredKeyException("A SecKey does not sign with $algorithm")
        }
        val signature = withData(data) { input ->
            ask("sign with $algorithm") { error -> SecKeyCreateSignature(key, name, input, error) }
        }
        EcdsaSignatureCodec.fromDer(algorithm, signature)
            ?: throw StoredKeyException("The SecKey signed, but not in DER")
    }

    override suspend fun keyAgreement(peerPublicKey: ByteArray): ByteArray = withContext(Dispatchers.IO) {
        val peer = withData(peerPublicKey) { point ->
            withDictionary(
                kSecAttrKeyType to kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass to kSecAttrKeyClassPublic,
            ) { attributes -> call("read the peer's key") { error -> SecKeyCreateWithData(point, attributes, error) } }
        }
        try {
            withDictionary { none ->
                ask("agree on a secret") { error ->
                    SecKeyCopyKeyExchangeResult(key, kSecKeyAlgorithmECDHKeyExchangeStandard, peer, none, error)
                }
            }
        } finally {
            CFRelease(peer)
        }
    }

    public companion object {
        /**
         * The key pair of [key]: its public key, an uncompressed point, and a [SecKeyPrivateKey].
         *
         * @throws IllegalArgumentException when [key] is not a P-256 or P-384 private key.
         */
        public fun of(key: SecKeyRef): KeyPair = KeyPair(publicKeyOf(key), SecKeyPrivateKey(key))
    }
}

/**
 * What the Security framework said when it refused, as the cause of a [StoredKeyException]: [error] has the domain and the
 * code, such as `errSecUserCanceled` or an `LAError`, which tell whether asking again makes sense.
 */
public class SecKeyException(public val error: NSError) :
    Exception("${error.domain} ${error.code}: ${error.localizedDescription}")

/** The uncompressed point of the public key, or what the representation of another kind of key is. */
private fun publicKeyOf(key: SecKeyRef): ByteArray {
    val publicKey = requireNotNull(SecKeyCopyPublicKey(key)) { "The SecKey has no public key" }
    try {
        return ask("give out its public key") { error -> SecKeyCopyExternalRepresentation(publicKey, error) }
    } finally {
        CFRelease(publicKey)
    }
}

private fun typeOf(publicKey: ByteArray): KeyType {
    val isPoint = publicKey.firstOrNull()?.toInt() == 4
    val type = listOf(KeyType.P256, KeyType.P384).firstOrNull { isPoint && it.publicKeyLength == publicKey.size }
    return requireNotNull(type) { "The SecKey is not on P-256 or P-384" }
}

/** The bytes that [block] returns, whose object is released. */
private fun ask(what: String, block: (CPointer<CFErrorRefVar>) -> CFDataRef?): ByteArray {
    val data = call(what, block)
    try {
        val size = CFDataGetLength(data)
        return if (size == 0L) ByteArray(0) else checkNotNull(CFDataGetBytePtr(data)).readBytes(size.convert())
    } finally {
        CFRelease(data)
    }
}

/** What [block] returns, or a [StoredKeyException] with what it says instead. */
private fun <T : Any> call(what: String, block: (CPointer<CFErrorRefVar>) -> T?): T = memScoped {
    val error = alloc<CFErrorRefVar>()
    error.value = null
    block(error.ptr) ?: throw failure(what, error.value)
}

private fun failure(what: String, error: CFErrorRef?): StoredKeyException {
    val cause = (CFBridgingRelease(error) as? NSError)?.let(::SecKeyException)
    val reason = cause?.let { ": ${it.message}" }.orEmpty()
    return StoredKeyException("The Security framework did not $what$reason", cause)
}

private inline fun <T> withData(bytes: ByteArray, block: (CFDataRef) -> T): T {
    val data = checkNotNull(
        if (bytes.isEmpty()) {
            CFDataCreate(null, null, 0)
        } else {
            bytes.usePinned { CFDataCreate(null, it.addressOf(0).reinterpret(), bytes.size.convert()) }
        },
    )
    try {
        return block(data)
    } finally {
        CFRelease(data)
    }
}

private inline fun <T> withDictionary(
    vararg entries: Pair<CFStringRef?, CFStringRef?>,
    block: (CFDictionaryRef) -> T,
): T {
    val dictionary = checkNotNull(
        CFDictionaryCreateMutable(null, 0, kCFTypeDictionaryKeyCallBacks.ptr, kCFTypeDictionaryValueCallBacks.ptr),
    )
    entries.forEach { (key, value) -> CFDictionarySetValue(dictionary, key, value) }
    try {
        return block(dictionary)
    } finally {
        CFRelease(dictionary)
    }
}
