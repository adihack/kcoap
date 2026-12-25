package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import javax.net.ssl.SSLException
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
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
    val versions: List<String> = listOfNotNull("TLSv1.2", "TLSv1.3".takeIf { hasAlpn })

    /**
     * Android 8's engine closes without close_notify (RFC 8446 §6.1), and has no other way to ask for it. The peer then
     * reads of an end that may be a cut.
     */
    val sendsCloseNotify: Boolean = androidLevel == null || androidLevel >= 28
}

/** For a test about what the JDK's TLS does and Android's, Conscrypt, does not: skipped on a device. */
internal fun assumeJdk(why: String) = assumeTrue(!TlsHere.isAndroid, why)

/** For a test about ALPN itself: skipped where the platform's TLS has none. */
internal fun assumeAlpn() = assumeTrue(TlsHere.hasAlpn, "Android has ALPN from API level 29 on")

internal fun assumeTls13() = assumeTrue("TLSv1.3" in TlsHere.versions, "Android has TLS 1.3 from API level 29 on")

/**
 * Whether the failure is the TLS alert [name] (RFC 8446 §6): Conscrypt has it in capitals, among words of its own, and
 * Android 10's leaves out the word alert.
 */
internal fun Throwable.isAlert(name: String): Boolean = generateSequence(this) { it.cause }.any {
    val message = it.message.orEmpty().lowercase()
    ("alert" in message && name in message) || "tlsv1_$name" in message
}

/** Reads the end of a connection that the peer closed, which is a failure where its TLS sends no close_notify. */
internal suspend fun assertEnds(connection: ByteStreamConnection, message: String? = null) =
    assertEnds(message) { connection.read(ByteArray(1), 0, 1) }

internal suspend fun assertEnds(message: String? = null, read: suspend () -> Int) {
    if (TlsHere.sendsCloseNotify) return assertEquals(-1, read(), message)
    val error = assertFailsWith<SSLException>(message) { read() }
    assertTrue("without TLS close_notify" in error.message.orEmpty(), "$message: $error")
}

/** For a test that is not about ALPN and connects to a port that was free, which without ALPN has to be allowed. */
internal fun clientConfig(
    trust: TlsTrust,
    pinner: CertificatePinner? = null,
    identity: TlsIdentity? = null,
): TlsClientConfig = TlsClientConfig(trust, pinner, allowsAnyPortWithoutAlpn = !TlsHere.hasAlpn, identity)

/** As [clientConfig], for the listener. */
internal fun serverConfig(
    identity: TlsIdentity,
    clientCertificates: TlsClientCertificates = TlsClientCertificates.NotRequested,
    maxPendingHandshakes: Int = 128,
    handshakeTimeout: Duration = 10.seconds,
): TlsServerConfig = TlsServerConfig(
    identity,
    clientCertificates,
    allowsAnyPortWithoutAlpn = !TlsHere.hasAlpn,
    maxPendingHandshakes,
    handshakeTimeout,
)
