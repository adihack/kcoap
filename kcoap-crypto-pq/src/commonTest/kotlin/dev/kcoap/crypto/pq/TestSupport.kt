package dev.kcoap.crypto.pq

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.ScriptedRandom

/** A copy with bit [bit] of byte [index] flipped. */
internal fun ByteArray.flipped(index: Int, bit: Int = 0): ByteArray =
    copyOf().also { it[index] = (it[index].toInt() xor (1 shl bit)).toByte() }

/** The raw material of a key made by a software backend. */
internal val PrivateKey.encoded: ByteArray get() = (this as SoftwarePrivateKey).encoded()

/** The post-quantum backend that takes every random byte from [draw]. */
internal fun backendDrawing(draw: (Int) -> ByteArray): CryptoBackend = PostQuantumCryptoBackend(
    object : CryptoBackend by DefaultCryptoBackend() {
        override suspend fun randomBytes(size: Int): ByteArray = draw(size)
    },
)

/** The post-quantum backend that draws [script] in order, such as NIST's `d || z`, `m`, `ξ` and `rnd`. */
internal fun scriptedBackend(vararg script: ByteArray): CryptoBackend = backendDrawing(ScriptedRandom(*script)::next)
