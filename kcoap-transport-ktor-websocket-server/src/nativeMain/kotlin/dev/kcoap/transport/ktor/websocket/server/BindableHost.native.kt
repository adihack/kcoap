package dev.kcoap.transport.ktor.websocket.server

// ktor-network 3.6.3 leaves the address out of the sockaddr_in6 it builds (NativeSocketAddressNix.kt), so binding to ::1
// listens on every interface. LinuxIpv6BindTest fails once ktor does it right.
internal actual val engineBindsIpv6Addresses: Boolean = false
