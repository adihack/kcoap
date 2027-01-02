package dev.kcoap.crypto.keystore

import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.x509.TestIssuer
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Provider
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.BeforeTest
import kotlin.test.assertNull

/**
 * The contract with keys in a PKCS#11 token, through the JDK's SunPKCS11: each key is made in the token, stored there
 * under an alias, and read with [JcaPrivateKey.load], as an application does after a restart. The token is SoftHSM 2
 * (https://github.com/softhsm/SoftHSMv2), which keeps the rules of a hardware one: no key ever leaves it.
 *
 * Needs the package `softhsm2` on this machine, since a token's library runs inside the process, where no container helps.
 * `SOFTHSM2_LIB` names the library if it is in none of the usual places.
 */
class SoftHsmInteropTest : StoredKeyContractTest() {
    @BeforeTest
    fun needsSoftHsm() {
        assumeTrue(library != null, "SoftHSM is not installed (apt install softhsm2)")
    }

    // SunPKCS11 has no Ed25519 or X25519.
    override suspend fun signingKey(algorithm: SignatureAlgorithm): KeyPair? = when (algorithm) {
        SignatureAlgorithm.ES256 -> inToken("secp256r1")
        SignatureAlgorithm.ES384 -> inToken("secp384r1")
        else -> null
    }

    override suspend fun agreementKey(curve: EcdhCurve): KeyPair? = when (curve) {
        EcdhCurve.P_256 -> inToken("secp256r1")
        EcdhCurve.P_384 -> inToken("secp384r1")
        else -> null
    }

    override val required: Set<Enum<*>> = setOf(
        SignatureAlgorithm.ES256, SignatureAlgorithm.ES384, EcdhCurve.P_256, EcdhCurve.P_384,
    )

    private suspend fun inToken(curve: String): KeyPair {
        val provider = token
        val store = KeyStore.getInstance("PKCS11", provider).apply { load(null, PIN.toCharArray()) }
        val made = KeyPairGenerator.getInstance("EC", provider)
            .apply { initialize(ECGenParameterSpec(curve)) }
            .generateKeyPair()
        assertNull(made.private.encoded, "the token gave the key out")
        // A certificate that somebody else signed, as an authority does: the token takes a key only together with one.
        val certificate = TestIssuer.root(software).issue("device", JcaPrivateKey.of(made.private, made.public))
        val parsed = CertificateFactory.getInstance("X.509").generateCertificate(certificate.inputStream())
        val alias = "key ${aliases.incrementAndGet()}"
        store.setKeyEntry(alias, made.private, null, arrayOf(parsed))
        return JcaPrivateKey.load(store, alias)
    }

    private companion object {
        const val PIN = "1234"
        val aliases = AtomicInteger()

        val library: String? = listOfNotNull(
            System.getenv("SOFTHSM2_LIB"),
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib64/pkcs11/libsofthsm2.so",
            "/usr/local/lib/softhsm/libsofthsm2.so",
            "/opt/homebrew/lib/softhsm/libsofthsm2.so",
        ).firstOrNull { File(it).exists() }

        /**
         * A new token, and the provider for it, which is not installed: a [JcaPrivateKey] has to remember it. The secrets
         * that the token agrees on must be readable, unlike its keys: EDHOC computes with them outside.
         */
        val token: Provider by lazy {
            // SoftHSM reads the place of its configuration from the environment, which the build sets for the tests.
            val configuration = File(checkNotNull(System.getenv("SOFTHSM2_CONF")) { "SOFTHSM2_CONF is not set" })
            val tokens = configuration.resolveSibling("tokens")
            tokens.deleteRecursively()
            tokens.mkdirs()
            configuration.writeText("directories.tokendir = $tokens\nobjectstore.backend = file\nlog.level = ERROR\n")
            run(
                "softhsm2-util", "--module", library!!, "--init-token", "--free", "--label", "kcoap",
                "--so-pin", "5678", "--pin", PIN,
            )
            val provider = configuration.resolveSibling("provider.cfg")
            provider.writeText(
                """
                name = kcoap
                library = $library
                slotListIndex = 0
                attributes(generate, CKO_PRIVATE_KEY, CKK_EC) = {
                  CKA_SIGN = true
                  CKA_DERIVE = true
                  CKA_SENSITIVE = true
                  CKA_EXTRACTABLE = false
                }
                attributes(*, CKO_SECRET_KEY, CKK_GENERIC_SECRET) = {
                  CKA_SENSITIVE = false
                  CKA_EXTRACTABLE = true
                }
                """.trimIndent(),
            )
            Security.getProvider("SunPKCS11").configure(provider.path)
        }

        private fun run(vararg command: String) {
            val process = ProcessBuilder(*command).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().readText()
            check(process.waitFor() == 0) { "${command.first()} failed: $output" }
        }
    }
}
