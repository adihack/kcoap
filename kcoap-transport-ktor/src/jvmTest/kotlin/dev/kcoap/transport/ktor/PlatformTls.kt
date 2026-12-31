package dev.kcoap.transport.ktor

import java.security.Provider
import java.security.Security
import kotlinx.coroutines.runBlocking
import org.conscrypt.Conscrypt
import org.junit.jupiter.api.Assumptions.assumeTrue

/** The TLS that the jvm code finds where it runs. */
internal enum class PlatformTls {
    /** The platform's own: the JDK's on a JVM, and on an Android device what that has. */
    JDK {
        override suspend fun <T> asPlatformWhile(block: suspend () -> T): T = block()
    },

    /**
     * Conscrypt, Android's provider, as its project builds it for a JVM. By AOSP's sources its engine is that of Android
     * 11 and later; what older ones do in another way is in docs/platforms.md.
     */
    ANDROID {
        override suspend fun <T> asPlatformWhile(block: suspend () -> T): T {
            val provider = runningConscrypt()
            check(Security.insertProviderAt(provider, 1) == 1) { "${provider.name} is there already" }
            return try {
                block()
            } finally {
                Security.removeProvider(provider.name)
            }
        }
    }, ;

    /** Whether it is Conscrypt, whose engine reports its states in other ways than the JDK's. */
    val isConscrypt: Boolean get() = this == ANDROID || TlsHere.androidLevel != null

    /**
     * Runs [block] on this platform: until it ends, everybody who asks for an `SSLContext` or a trust manager gets this
     * one's. They belong together: Conscrypt's engine names the key exchange of TLS 1.3 to the trust manager in a way
     * that the JDK's does not take. Keys and signatures stay the JDK's.
     */
    abstract suspend fun <T> asPlatformWhile(block: suspend () -> T): T

    /** As [asPlatformWhile], for a [block] that does not suspend. */
    fun <T> asPlatform(block: () -> T): T = runBlocking { asPlatformWhile { block() } }

    /** Offers no more than that, so that the other side of a test does not come to run on Conscrypt's cryptography. */
    private class TlsOnly(conscrypt: Provider) : Provider("KcoapTestConscrypt", "1", "Conscrypt's TLS") {
        init {
            for (service in listOf("SSLContext.TLS", "TrustManagerFactory.PKIX")) put(service, conscrypt.getProperty(service))
        }
    }

    internal companion object {
        /** Those that a test can run on here; a device has none but its own. */
        val here: List<PlatformTls> = if (TlsHere.androidLevel == null) entries else listOf(JDK)

        /** An Error too: a native library that is not there or does not load is an UnsatisfiedLinkError. */
        private val conscrypt: Result<Provider> by lazy { runCatching { TlsOnly(Conscrypt.newProviderBuilder().provideTrustManager(true).build()) } }

        /** Skips the test where Conscrypt has no native library, which it has where kcoap's CI runs these tests. */
        private fun runningConscrypt(): Provider = conscrypt.getOrElse { failure ->
            val system = "${System.getProperty("os.name")} ${System.getProperty("os.arch")}"
            if (system == "Linux amd64") throw AssertionError("Conscrypt has to run on $system", failure)
            assumeTrue(false, "Conscrypt's native library does not load on $system: $failure")
            throw failure
        }
    }
}
