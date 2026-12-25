package dev.kcoap.crypto.x509

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.EcdsaSignatureCodec
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.x509.TestCertificates.algorithm
import dev.kcoap.crypto.x509.TestCertificates.bitString
import dev.kcoap.crypto.x509.TestCertificates.name
import dev.kcoap.crypto.x509.TestCertificates.oid
import dev.kcoap.crypto.x509.TestCertificates.sequence
import dev.kcoap.crypto.x509.TestCertificates.subjectPublicKeyInfo
import dev.kcoap.crypto.x509.TestCertificates.tlv
import dev.kcoap.crypto.x509.TestCertificates.utcTime

/**
 * The fields of a certificate that is about to be signed, each as DER. They start out as RFC 5280 wants them, and a test
 * replaces the one it is about, so that a refused certificate is refused for that and nothing else.
 */
internal class CertificateFields(
    var signatureAlgorithm: ByteArray,
    var issuer: ByteArray,
    var subject: ByteArray,
    var subjectPublicKeyInfo: ByteArray,
    /** The content of the Extensions SEQUENCE. */
    val extensions: MutableList<ByteArray>,
) {
    var version: ByteArray = tlv(0xA0, tlv(0x02, byteArrayOf(2)))
    var serialNumber: ByteArray = tlv(0x02, byteArrayOf(0x4D, 1))
    var notBefore: ByteArray = utcTime("260101000000Z")
    var notAfter: ByteArray = utcTime("360101000000Z")
    var uniqueIdentifiers: ByteArray = ByteArray(0)
    var afterExtensions: ByteArray = ByteArray(0)

    /** The algorithm outside the signed data; null for the same one. */
    var outerAlgorithm: ByteArray? = null

    /** Changes the signed data after it was signed. */
    var afterSigning: (ByteArray) -> ByteArray = { it }

    /** Changes the BIT STRING content of the signature. */
    var signature: (ByteArray) -> ByteArray = { it }

    fun signedData(): ByteArray = sequence(
        version, serialNumber, signatureAlgorithm, issuer, sequence(notBefore, notAfter), subject, subjectPublicKeyInfo,
        uniqueIdentifiers,
        if (extensions.isEmpty()) ByteArray(0) else tlv(0xA3, sequence(*extensions.toTypedArray())),
        afterExtensions,
    )
}

/** An authority with real keys, whose signatures verify. [certificate] is its own, issued by itself or by another. */
internal class TestIssuer private constructor(
    private val backend: CryptoBackend,
    val keys: KeyPair,
    val name: ByteArray,
) {
    lateinit var certificate: ByteArray
        private set

    /** The end-entity certificate of [commonName], with [keys] and the usual extensions, after [change]. */
    suspend fun issue(commonName: String, keys: KeyPair, change: CertificateFields.() -> Unit = {}): ByteArray =
        sign(fieldsFor(commonName, keys, mutableListOf(keyUsage(usageOf(keys.type)))).apply(change))

    /** An authority below this one. */
    suspend fun authority(
        commonName: String,
        type: KeyType = keys.type,
        change: CertificateFields.() -> Unit = {},
    ): TestIssuer {
        val below = TestIssuer(backend, backend.generateKeyPair(type), name(commonName))
        below.certificate = sign(fieldsFor(commonName, below.keys, authorityExtensions()).apply(change))
        return below
    }

    /** Signs [fields] as they are. */
    suspend fun sign(fields: CertificateFields): ByteArray = signed(fields, fields.signedData())

    /** Signs [signedData], which need not be what [fields] encode to. */
    suspend fun signed(fields: CertificateFields, signedData: ByteArray): ByteArray {
        val algorithm = signatureAlgorithm(keys.type)
        val raw = backend.sign(algorithm, keys.privateKey, signedData)
        val isEcdsa = algorithm == SignatureAlgorithm.ES256 || algorithm == SignatureAlgorithm.ES384
        val signature = if (isEcdsa) EcdsaSignatureCodec.toDer(algorithm, raw) else raw
        return sequence(
            fields.afterSigning(signedData),
            fields.outerAlgorithm ?: fields.signatureAlgorithm,
            bitString(fields.signature(signature)),
        )
    }

    fun fieldsFor(commonName: String, subjectKeys: KeyPair, extensions: MutableList<ByteArray>): CertificateFields =
        CertificateFields(
            signatureAlgorithm = signatureAlgorithmIdentifier(keys.type),
            issuer = name,
            subject = name(commonName),
            subjectPublicKeyInfo = subjectPublicKeyInfo(keyAlgorithm(subjectKeys.type), subjectKeys.publicKey),
            extensions = extensions,
        )

    companion object {
        /** An authority that issued its own certificate. */
        suspend fun root(
            backend: CryptoBackend,
            commonName: String = "Test Root",
            type: KeyType = KeyType.P256,
            keys: KeyPair? = null,
            change: CertificateFields.() -> Unit = {},
        ): TestIssuer {
            val root = TestIssuer(backend, keys ?: backend.generateKeyPair(type), name(commonName))
            root.certificate = root.sign(root.fieldsFor(commonName, root.keys, authorityExtensions()).apply(change))
            return root
        }

        const val DIGITAL_SIGNATURE = 0
        const val KEY_AGREEMENT = 4
        const val KEY_CERT_SIGN = 5
        const val CRL_SIGN = 6

        fun authorityExtensions(pathLength: Int? = null): MutableList<ByteArray> =
            mutableListOf(basicConstraints(true, pathLength), keyUsage(KEY_CERT_SIGN, CRL_SIGN))

        fun extension(oidHex: String, value: ByteArray, isCritical: Boolean = false): ByteArray =
            sequence(oid(oidHex), if (isCritical) TRUE else ByteArray(0), tlv(0x04, value))

        fun basicConstraints(isAuthority: Boolean, pathLength: Int? = null): ByteArray = extension(
            "551d13",
            sequence(
                if (isAuthority) TRUE else ByteArray(0),
                pathLength?.let { tlv(0x02, byteArrayOf(it.toByte())) } ?: ByteArray(0),
            ),
            isCritical = true,
        )

        /** A keyUsage with [bits], none of them above 7. */
        fun keyUsage(vararg bits: Int): ByteArray {
            val byte = bits.fold(0) { acc, bit -> acc or (0x80 ushr bit) }
            val content = byteArrayOf((7 - bits.max()).toByte(), byte.toByte())
            return extension("551d0f", tlv(0x03, content), isCritical = true)
        }

        fun extendedKeyUsage(vararg oidsHex: String): ByteArray =
            extension("551d25", sequence(*oidsHex.map(::oid).toTypedArray()))

        fun alternativeNames(vararg names: ByteArray, isCritical: Boolean = false): ByteArray =
            extension("551d11", sequence(*names), isCritical)

        fun dnsName(name: String): ByteArray = tlv(0x82, name.encodeToByteArray())

        fun uri(uri: String): ByteArray = tlv(0x86, uri.encodeToByteArray())

        val TRUE: ByteArray = tlv(0x01, byteArrayOf(-1))

        /** id-kp-serverAuth, id-kp-clientAuth and anyExtendedKeyUsage. */
        const val SERVER_AUTH = "2b06010505070301"
        const val CLIENT_AUTH = "2b06010505070302"
        const val ANY_PURPOSE = "551d2500"

        private fun usageOf(type: KeyType): Int =
            if (SignatureAlgorithm.entries.any { it.keyType == type }) DIGITAL_SIGNATURE else KEY_AGREEMENT

        fun signatureAlgorithm(type: KeyType): SignatureAlgorithm =
            SignatureAlgorithm.entries.first { it.keyType == type }

        fun signatureAlgorithmIdentifier(type: KeyType): ByteArray = when (type) {
            KeyType.P256 -> algorithm("2a8648ce3d040302")
            KeyType.P384 -> algorithm("2a8648ce3d040303")
            else -> keyAlgorithm(type)
        }

        fun keyAlgorithm(type: KeyType): ByteArray = when (type) {
            KeyType.P256 -> algorithm(TestCertificates.EC_PUBLIC_KEY, TestCertificates.P_256)
            KeyType.P384 -> algorithm(TestCertificates.EC_PUBLIC_KEY, TestCertificates.P_384)
            KeyType.ED25519 -> algorithm("2b6570")
            KeyType.X25519 -> algorithm(TestCertificates.X25519)
            KeyType.ML_DSA_44 -> algorithm(TestCertificates.ML_DSA_44)
            KeyType.ML_DSA_65 -> algorithm("608648016503040312")
            KeyType.ML_DSA_87 -> algorithm(TestCertificates.ML_DSA_87)
            else -> error("No certificate for a $type key")
        }
    }
}
