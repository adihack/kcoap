package dev.kcoap.crypto.keystore

import dev.kcoap.common.KcoapException

/**
 * A key store did not do what it was asked with a key: the key is gone or may not be used that way, the user did not
 * unlock it, the token does not answer. The [cause] is what the platform said, when it says it with an exception, such as
 * Android's `UserNotAuthenticatedException`. A [KcoapException].
 *
 * It is a failure of this side, so a handshake that ends with it can be tried again once the store is ready.
 */
public class StoredKeyException(message: String, cause: Throwable? = null) : KcoapException(message, cause)
