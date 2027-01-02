package dev.kcoap.coap

import dev.kcoap.common.InternalKcoapApi

/**
 * A body that is read in pieces while it is sent, for one that is not to be held in memory, such as a firmware file. The
 * blocks of Block-wise transfer (RFC 7959) and Q-Block (RFC 9177) are read one by one, as they go out.
 *
 * It is read at any place and in any order, rather than from the beginning to the end: a block that got lost is read again,
 * an upload may start over with smaller blocks, and a client may ask for any block. So one source serves any number of
 * peers at the same time, each at a place of its own, and nothing of it is kept for them.
 *
 * kcoap never closes a source, since a peer may ask for a block again long after it got the last one. Keep what it reads
 * from open for as long as the source is in use, or open it in [read].
 *
 * ```
 * class FileSource(private val file: FileChannel) : BodySource {
 *     override val size: Long = file.size()
 *     override suspend fun read(offset: Long, length: Int): ByteArray = withContext(Dispatchers.IO) {
 *         val bytes = ByteBuffer.allocate(length)
 *         while (bytes.hasRemaining() && file.read(bytes, offset + bytes.position()) > 0) Unit
 *         bytes.array()
 *     }
 * }
 * ```
 */
public interface BodySource {
    /**
     * How many bytes the body has. It stays the same, as do the bytes: what changes is another body, with a source of its own.
     * At most [MAX_SIZE] can be sent.
     */
    public val size: Long

    /**
     * The [length] bytes from [offset] on, exactly, all within [size]. Called from several coroutines at once when several
     * peers get the body, and more than once for the same bytes.
     *
     * What it throws ends the transfer: a request fails with a `CoapException` that has it as its cause, and a server
     * answers the block with 5.00 Internal Server Error.
     */
    @Throws(Exception::class)
    public suspend fun read(offset: Long, length: Int): ByteArray

    public companion object {
        /** 1 GiB, as far as block numbers of 20 bits reach in blocks of 1024 bytes (RFC 7959 §2.2, RFC 8323 §6). */
        public const val MAX_SIZE: Long = 1L shl 30
    }
}

/** A source of [size] bytes that [read] reads; see [BodySource.read] for what it has to do. */
public fun BodySource(size: Long, read: suspend (offset: Long, length: Int) -> ByteArray): BodySource {
    require(size >= 0) { "A body cannot have $size bytes" }
    return object : BodySource {
        override val size: Long = size
        override suspend fun read(offset: Long, length: Int): ByteArray = read(offset, length)
        override fun toString(): String = "BodySource($size bytes)"
    }
}

/** A source of these bytes, which are not copied: do not change them while it is in use. */
public fun ByteArray.asBodySource(): BodySource = BytesSource(this)

private class BytesSource(private val bytes: ByteArray) : BodySource {
    override val size: Long get() = bytes.size.toLong()
    override suspend fun read(offset: Long, length: Int): ByteArray =
        bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
    override fun toString(): String = "BodySource(${bytes.size} bytes)"
}

/**
 * [BodySource.read], for the stack: a source that gives another number of bytes than it was asked for would have the peer
 * assemble something else than the body.
 *
 * @throws IllegalStateException when it does.
 */
@InternalKcoapApi
public suspend fun BodySource.readExactly(offset: Long, length: Int): ByteArray {
    if (length == 0) return ByteArray(0)
    val bytes = read(offset, length)
    check(bytes.size == length) { "$this gave ${bytes.size} bytes from $offset on, not $length" }
    return bytes
}
