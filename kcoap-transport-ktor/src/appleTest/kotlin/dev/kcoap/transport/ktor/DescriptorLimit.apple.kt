@file:OptIn(ExperimentalForeignApi::class)

package dev.kcoap.transport.ktor

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import platform.posix.RLIMIT_NOFILE
import platform.posix.getrlimit
import platform.posix.rlimit
import platform.posix.setrlimit

internal actual fun allowDescriptors(count: Int): Unit = memScoped {
    val limit = alloc<rlimit>()
    check(getrlimit(RLIMIT_NOFILE, limit.ptr) == 0) { "getrlimit failed" }
    if (limit.rlim_cur >= count.toULong()) return
    limit.rlim_cur = count.toULong()
    check(setrlimit(RLIMIT_NOFILE, limit.ptr) == 0) { "the process may not have $count descriptors" }
}
