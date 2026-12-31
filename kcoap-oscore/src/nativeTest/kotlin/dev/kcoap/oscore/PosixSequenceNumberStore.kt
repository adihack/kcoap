package dev.kcoap.oscore

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import platform.posix.ENOENT
import platform.posix.O_CREAT
import platform.posix.O_RDONLY
import platform.posix.O_TRUNC
import platform.posix.O_WRONLY
import platform.posix.close
import platform.posix.errno
import platform.posix.fsync
import platform.posix.open
import platform.posix.read
import platform.posix.rename
import platform.posix.strerror
import platform.posix.write

/** The store that kcoap-oscore's README gives for Kotlin/Native, which [PosixSequenceNumberStoreTest] tests. */
@OptIn(ExperimentalForeignApi::class)
internal class PosixSequenceNumberStore(private val directory: String) : SequenceNumberStore {
    private val lock = Mutex()

    override suspend fun load(contextName: String): Long? = lock.withLock {
        withContext(Dispatchers.IO) {
            val path = "$directory/$contextName.seq"
            val file = open(path, O_RDONLY)
            if (file < 0 && errno == ENOENT) return@withContext null
            check(file >= 0) { failed("open", path) }
            try {
                val bytes = ByteArray(20)
                val count = bytes.usePinned { read(file, it.addressOf(0), bytes.size.convert()) }.toInt()
                check(count >= 0) { failed("read", path) }
                bytes.decodeToString(0, count).trim().toLong()
            } finally {
                close(file)
            }
        }
    }

    override suspend fun store(contextName: String, limit: Long) {
        lock.withLock {
            withContext(Dispatchers.IO) {
                val path = "$directory/$contextName.seq"
                val temporary = "$path.tmp"
                val file = open(temporary, O_CREAT or O_WRONLY or O_TRUNC, OWNER_ONLY)
                check(file >= 0) { failed("open", temporary) }
                try {
                    val bytes = limit.toString().encodeToByteArray()
                    val count = bytes.usePinned { write(file, it.addressOf(0), bytes.size.convert()) }.toInt()
                    check(count == bytes.size) { failed("write", temporary) }
                    flush(file, temporary) // the new value is on disk
                } finally {
                    close(file)
                }
                // Readers see the old value or the new one, never a torn one.
                check(rename(temporary, path) == 0) { failed("rename", path) }
                val parent = open(directory, O_RDONLY)
                check(parent >= 0) { failed("open", directory) }
                try {
                    flush(parent, directory) // the rename is on disk too
                } finally {
                    close(parent)
                }
            }
        }
    }

    // On iOS and macOS: fcntl(file, F_FULLFSYNC), since fsync leaves the value in the drive's cache there.
    private fun flush(file: Int, path: String) = check(fsync(file) == 0) { failed("fsync", path) }

    private fun failed(call: String, path: String) = "$call of $path failed: ${strerror(errno)?.toKString()}"

    private companion object {
        const val OWNER_ONLY = 0x180 // 0600, which only the owner reads and writes
    }
}
