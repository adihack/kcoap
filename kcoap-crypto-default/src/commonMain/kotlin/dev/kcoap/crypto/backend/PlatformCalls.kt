package dev.kcoap.crypto.backend

import kotlin.coroutines.cancellation.CancellationException

// How failures of the platform's cryptography leave the backend, the same way on every platform.
//
// Protocol code catches exceptions from a backend and turns them into protocol errors (an invalid peer
// key aborts EDHOC, RFC 9528 §9.8), and it asks a backend what it can do through
// UnsupportedAlgorithmException (see the supports members of CryptoBackend,
// docs/adr/0001-crypto-capabilities.md). Platforms do not report failures
// that way: JCA, CommonCrypto and OpenSSL throw their own exception types, and a WebCrypto rejection is
// not a Kotlin exception at all (a DOMException on JS, a bare Throwable on Wasm). These helpers map
// both, without knowing which platform they run on. Whether a failure means that the platform lacks the
// algorithm is not theirs to say: DefaultCryptoBackend finds out by trying it.

/**
 * Runs [block], a call into the platform on caller or peer input, so that every failure leaves as an
 * [Exception]: the platform's own exceptions pass through, anything else becomes an
 * [IllegalArgumentException], since the platform rejected what it was given.
 */
internal inline fun <T> platformCall(algorithm: String, block: () -> T): T = try {
    block()
} catch (e: Throwable) {
    throw asException(e, algorithm)
}

/** [error] if it is an [Exception] or must not be caught, otherwise an [IllegalArgumentException] about it. */
internal fun asException(error: Throwable, algorithm: String): Throwable =
    if (error is Exception || !isPlatformFailure(error)) {
        error
    } else {
        IllegalArgumentException("$algorithm: the platform rejected the input ($error)", error)
    }

/**
 * Whether [error] is the platform reporting that an operation failed, as opposed to cancellation or a
 * fatal error. Not every such report is an [Exception].
 */
internal fun isPlatformFailure(error: Throwable): Boolean = error !is CancellationException && error !is Error
