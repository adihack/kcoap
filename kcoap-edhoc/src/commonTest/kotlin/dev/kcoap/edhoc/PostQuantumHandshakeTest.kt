package dev.kcoap.edhoc

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.pq.PostQuantumCryptoBackend

/** The post-quantum suites on every target, with `kcoap-crypto-pq` on both sides. */
class PostQuantumHandshakeTest : PostQuantumHandshakes(
    initiatorBackend = PostQuantumCryptoBackend(DefaultCryptoBackend()),
    responderBackend = PostQuantumCryptoBackend(DefaultCryptoBackend()),
)
