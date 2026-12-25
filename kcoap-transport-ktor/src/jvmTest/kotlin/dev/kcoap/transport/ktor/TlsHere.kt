package dev.kcoap.transport.ktor

import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * What the platform's own TLS has where the jvm tests run: everything on a JVM, and on an Android device
 * (samples/android-consumer/device-tests) what its API level brings.
 */
internal object TlsHere {
    /** The API level of the device, or null on a JVM. */
    val androidLevel: Int? = try {
        Class.forName("android.os.Build\$VERSION").getField("SDK_INT").getInt(null)
    } catch (e: ClassNotFoundException) {
        null
    }

    val isAndroid: Boolean = androidLevel != null

    /** Android has both from API level 29 on; what a test does not find here, it leaves out. */
    val hasAlpn: Boolean = androidLevel == null || androidLevel >= 29
    val versions: List<String> = if (androidLevel == null || androidLevel >= 29) listOf("TLSv1.2", "TLSv1.3") else listOf("TLSv1.2")
}

/** For a test about what the JDK's TLS does and Android's, Conscrypt, does not: skipped on a device. */
internal fun assumeJdk(why: String) = assumeTrue(!TlsHere.isAndroid, why)

/** For a test about ALPN itself: skipped where the platform's TLS has none. */
internal fun assumeAlpn() = assumeTrue(TlsHere.hasAlpn, "Android has ALPN from API level 29 on")

/** Whether the failure is the TLS alert [name] (RFC 8446 §6): Conscrypt has it in capitals, among words of its own. */
internal fun Throwable.isAlert(name: String): Boolean =
    generateSequence(this) { it.cause }.any { "alert" in it.message.orEmpty().lowercase() && name in it.message.orEmpty().lowercase() }

/** For a test that is not about ALPN and connects to a port that was free, which without ALPN has to be allowed. */
internal fun clientConfig(trust: TlsTrust, pinner: CertificatePinner? = null, identity: TlsIdentity? = null): TlsClientConfig =
    TlsClientConfig(trust, pinner, allowsAnyPortWithoutAlpn = !TlsHere.hasAlpn, identity)

/** As [clientConfig], for the listener. */
internal fun serverConfig(
    identity: TlsIdentity,
    clientCertificates: TlsClientCertificates = TlsClientCertificates.NotRequested,
    maxPendingHandshakes: Int = 128,
    handshakeTimeout: Duration = 10.seconds,
): TlsServerConfig = TlsServerConfig(identity, clientCertificates, allowsAnyPortWithoutAlpn = !TlsHere.hasAlpn, maxPendingHandshakes, handshakeTimeout)
