package dev.kcoap.transport.ktor

import java.net.Inet6Address
import java.net.InetAddress

internal actual fun lookUpHost(name: String): List<IpAddress> = InetAddress.getAllByName(name).map(::ipAddressOf)

internal fun ipAddressOf(address: InetAddress): IpAddress =
    IpAddress(address.address, (address as? Inet6Address)?.scopeId ?: 0)
