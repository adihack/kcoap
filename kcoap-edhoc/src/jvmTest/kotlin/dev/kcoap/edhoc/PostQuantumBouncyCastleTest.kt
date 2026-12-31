package dev.kcoap.edhoc

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
import dev.kcoap.crypto.pq.PostQuantumCryptoBackend

/** The post-quantum suites with `kcoap-crypto-bc` on both sides. */
class PostQuantumBouncyCastleTest : PostQuantumHandshakes(
    initiatorBackend = BouncyCastleCryptoBackend(DefaultCryptoBackend()),
    responderBackend = BouncyCastleCryptoBackend(DefaultCryptoBackend()),
)

/** `kcoap-crypto-pq` as the Initiator, Bouncy Castle as the Responder. */
class PostQuantumInitiatorWithBouncyCastleTest : PostQuantumHandshakes(
    initiatorBackend = PostQuantumCryptoBackend(DefaultCryptoBackend()),
    responderBackend = BouncyCastleCryptoBackend(DefaultCryptoBackend()),
)

/** Bouncy Castle as the Initiator, `kcoap-crypto-pq` as the Responder. */
class PostQuantumResponderWithBouncyCastleTest : PostQuantumHandshakes(
    initiatorBackend = BouncyCastleCryptoBackend(DefaultCryptoBackend()),
    responderBackend = PostQuantumCryptoBackend(DefaultCryptoBackend()),
)
