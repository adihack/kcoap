package dev.kcoap.crypto.backend

import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm

/**
 * Something the platform's cryptography does or does not do. When a call into the platform fails, the backend
 * asks whether the operation runs at all, on keys and input of its own (`DefaultCryptoBackend.rehearse`), and
 * keeps the answer in its [CapabilityMemo], whose question this is. The answers of `supports` are kept there too,
 * under the algorithms themselves.
 */
internal sealed interface PlatformOperation {
    /** The algorithm, as an `UnsupportedAlgorithmException` names it. */
    val algorithm: String

    data class Sealing(val aead: AeadAlgorithm) : PlatformOperation {
        override val algorithm: String get() = aead.name
    }

    data class BlockEncryption(val keyLength: Int) : PlatformOperation {
        override val algorithm: String get() = "AES-${8 * keyLength}"
    }

    data class KeyGeneration(val type: KeyType) : PlatformOperation {
        override val algorithm: String get() = type.name
    }

    data class KeyAgreement(val type: KeyType) : PlatformOperation {
        override val algorithm: String get() = type.name
    }

    data class Signing(val signature: SignatureAlgorithm) : PlatformOperation {
        override val algorithm: String get() = signature.name
    }

    data class Hashing(val hash: HashAlgorithm) : PlatformOperation {
        override val algorithm: String get() = hash.name
    }

    data class Authentication(val hash: HashAlgorithm) : PlatformOperation {
        override val algorithm: String get() = "HMAC-${hash.name}"
    }
}
