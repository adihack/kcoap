package dev.kcoap.transport.ktor

import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.SocketException

internal actual fun lookUpHost(name: String): List<IpAddress> = InetAddress.getAllByName(name).map(::ipAddressOf)

internal actual fun interfaceIndex(name: String): Int = NetworkInterface.getByName(name)?.index ?: 0

internal actual fun interfaceName(index: Int): String? = try {
    NetworkInterface.getByIndex(index)?.name
} catch (e: SocketException) {
    // The system would not list its interfaces; the index does as well.
    null
}

internal fun ipAddressOf(address: InetAddress): IpAddress =
    IpAddress(address.address, (address as? Inet6Address)?.scopeId ?: 0)
