package dev.kcoap.cose

import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBool
import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.asArray
import dev.kcoap.cbor.asBytes
import dev.kcoap.cbor.asInt
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.KcoapException
import dev.kcoap.common.toHex
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.Sec1
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.isEd25519KeyOfLowOrder

/** COSE key types (RFC 9053 §7, RFC 9052 §7). */
public enum class CoseKeyType(public val value: Int) {
    /** Octet key pair: X25519, X448, Ed25519, Ed448. */
    OKP(1),

    /** Elliptic curve with x and y: P-256, P-384, P-521. */
    EC2(2),

    /** Algorithm Key Pair, used for ML-DSA keys (RFC 9964 §3). */
    AKP(7),
    ;

    public companion object {
        public fun fromValue(value: Int): CoseKeyType? = entries.firstOrNull { it.value == value }
    }
}

/** COSE elliptic curves (RFC 9053 §7.1). */
public enum class CoseCurve(public val value: Int, public val keyType: KeyType) {
    P_256(1, KeyType.P256),
    P_384(2, KeyType.P384),
    X25519(4, KeyType.X25519),
    X448(5, KeyType.X448),
    ED25519(6, KeyType.ED25519),
    ;

    public companion object {
        public fun fromValue(value: Int): CoseCurve? = entries.firstOrNull { it.value == value }
    }
}

/**
 * A public COSE_Key (RFC 9052 §7). Private parts are never modelled: private keys live in a
 * [dev.kcoap.crypto.CryptoBackend].
 *
 * Map labels: kty 1, kid 2, alg 3, key_ops 4, crv -1, x -2, y -3. AKP keys (RFC 9964 §3) have no curve and
 * carry their public key as `pub` under label -1 instead. The order of [encode] follows the
 * examples in RFC 9529 (kty, kid, crv, x, y), so credentials built from this class match the traces byte
 * for byte.
 *
 * @throws IllegalArgumentException when the parts do not make a key of [keyType]: a curve of another type (RFC 9053
 *   §7.1), a missing curve, y or algorithm, or one of them too many.
 */
public class CoseKey(
    public val keyType: CoseKeyType,
    public val curve: CoseCurve?,
    x: ByteArray,
    y: ByteArray? = null,
    kid: ByteArray? = null,
    /** COSE algorithm id, when the key is restricted to one; [permitsAlgorithm] compares it with the one in use. */
    public val algorithm: Int? = null,
    keyOperations: Set<Int>? = null,
) {
    private val xBytes = x.copyOf()
    private val yBytes = y?.copyOf()
    private val kidBytes = kid?.copyOf()

    init {
        when (keyType) {
            CoseKeyType.EC2 -> require(curve != null && yBytes != null) { "EC2 keys need a curve and y" }
            CoseKeyType.OKP -> require(curve != null && yBytes == null) { "OKP keys have a curve and no y" }
            CoseKeyType.AKP -> require(curve == null && algorithm != null) { "AKP keys have an algorithm and no curve" }
        }
        // RFC 9053 §2.1, §2.2: the type decides which algorithms a key is for, and what its raw form is.
        require(curve == null || keyType == keyTypeOf(curve)) { "$keyType keys are not on $curve (RFC 9053 §7.1)" }
    }

    /** x for EC2 and OKP; the public key `pub` for AKP. */
    public val x: ByteArray get() = xBytes.copyOf()
    public val y: ByteArray? get() = yBytes?.copyOf()
    public val kid: ByteArray? get() = kidBytes?.copyOf()

    /**
     * The operations `key_ops` restricts the key to (RFC 9052 §7.1, Table 5), or null when it does not.
     * [permitsVerification] and [permitsKeyAgreement] say what they mean for a public key.
     */
    public val keyOperations: Set<Int>? = keyOperations?.toSet()

    /** Whether `key_ops` lets the key verify signatures: it must name "verify" if present (RFC 9053 §2.1, §2.2). */
    public val permitsVerification: Boolean get() = keyOperations?.contains(OPERATION_VERIFY) ?: true

    /**
     * Whether `key_ops` lets the public key enter a key agreement. If present it must be empty for a public key
     * (RFC 9053 §6.3.1); one that names "derive key" or "derive bits", the operations of its private key, is
     * accepted too.
     */
    public val permitsKeyAgreement: Boolean
        get() = keyOperations?.let { it.isEmpty() || OPERATION_DERIVE_KEY in it || OPERATION_DERIVE_BITS in it } ?: true

    /**
     * Whether `alg` lets the key be used with [signature] (RFC 9052 §7.1: "If this parameter is present in the key
     * structure, the application MUST verify that this algorithm matches the algorithm for which the key is being
     * used"). RFC 9864 deprecates ES256, ES384 and EdDSA for identifiers that name the curve as well, ESP256, ESP384
     * and Ed25519. As kcoap uses each algorithm with one curve only, the two mean the same, and either is a match.
     */
    public fun permitsAlgorithm(signature: SignatureAlgorithm): Boolean =
        algorithm == null || algorithm == signature.coseId || algorithm == signature.fullySpecifiedCoseId

    /**
     * The one algorithm that this key verifies signatures with, or null when its type, `alg` or `key_ops` allow none.
     * An Ed25519 key of low order has none either: anybody can write signatures that verify under it.
     */
    internal val verificationAlgorithm: SignatureAlgorithm?
        get() {
            if (curve == CoseCurve.ED25519 && isEd25519KeyOfLowOrder(xBytes)) return null
            val signature = if (keyType == CoseKeyType.AKP) {
                akpAlgorithm(algorithm)
            } else {
                SignatureAlgorithm.entries.firstOrNull { it.keyType == curve?.keyType }
            }
            return signature?.takeIf { permitsVerification && permitsAlgorithm(it) }
        }

    /** The public key in the raw encoding [dev.kcoap.crypto.CryptoBackend] expects. */
    public fun rawPublicKey(): ByteArray = when (keyType) {
        CoseKeyType.EC2 -> byteArrayOf(0x04) + xBytes + yBytes!!
        CoseKeyType.OKP, CoseKeyType.AKP -> xBytes.copyOf()
    }

    public fun toCbor(): CborMap {
        val entries = mutableListOf<Pair<CborValue, CborValue>>(LABEL_KTY.toCbor() to keyType.value.toCbor())
        kidBytes?.let { entries += LABEL_KID.toCbor() to it.toCbor() }
        algorithm?.let { entries += LABEL_ALG.toCbor() to it.toCbor() }
        keyOperations?.let { entries += LABEL_KEY_OPS.toCbor() to CborArray(it.map(Int::toCbor)) }
        curve?.let { entries += LABEL_CRV.toCbor() to it.value.toCbor() }
        entries += (if (keyType == CoseKeyType.AKP) LABEL_AKP_PUB else LABEL_X).toCbor() to xBytes.toCbor()
        yBytes?.let { entries += LABEL_Y.toCbor() to it.toCbor() }
        return CborMap(entries)
    }

    public fun encode(): ByteArray = toCbor().encode()

    override fun equals(other: Any?): Boolean =
        other is CoseKey && keyType == other.keyType && curve == other.curve && algorithm == other.algorithm &&
            keyOperations == other.keyOperations &&
            xBytes.contentEquals(other.xBytes) && yBytes.contentEquals(other.yBytes) &&
            kidBytes.contentEquals(other.kidBytes)

    override fun hashCode(): Int = 31 * keyType.hashCode() + xBytes.contentHashCode()

    override fun toString(): String =
        "CoseKey($keyType${curve?.let { ", $it" } ?: ""}${kidBytes?.let { ", kid=${it.toHex()}" } ?: ""})"

    public companion object {
        public const val LABEL_KTY: Int = 1
        public const val LABEL_KID: Int = 2
        public const val LABEL_ALG: Int = 3
        public const val LABEL_KEY_OPS: Int = 4
        public const val LABEL_CRV: Int = -1
        public const val LABEL_X: Int = -2
        public const val LABEL_Y: Int = -3

        /** The public key of an AKP key; it shares label -1 with crv of the other key types. */
        public const val LABEL_AKP_PUB: Int = -1

        // The private part of an EC2 or OKP key (RFC 9053 §7.1.1, §7.2) and of an AKP key (RFC 9964 §3).
        private const val LABEL_D = -4
        private const val LABEL_AKP_PRIV = -2

        // RFC 9052 §7.1, Table 5.
        private const val OPERATION_VERIFY = 2
        private const val OPERATION_DERIVE_KEY = 7
        private const val OPERATION_DERIVE_BITS = 8

        /** The algorithms that RFC 9964 §5 defines for keys of type AKP. */
        private val AKP_ALGORITHMS =
            listOf(SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87)

        /**
         * Parses a COSE_Key map. Unknown parameters are ignored, as RFC 9052 §7 allows.
         *
         * An EC2 key on P-256 or P-384 may give y as its sign bit instead of the coordinate, `true` for an
         * odd y (RFC 9053 §7.1.1, a compressed point). The coordinate is computed with [Sec1], so [y],
         * [rawPublicKey] and [encode] carry it in full.
         *
         * @throws CborException for a map that is not a COSE_Key kcoap supports, among them
         *   - a map with the same label twice (RFC 9052 §9), since two implementations could read two keys in it;
         *   - a key with its private part (`d`, or `priv` of an ML-DSA key, RFC 9964 §3): a credential keeps the bytes
         *     that it was read from, so the peers of an endpoint would get its private key;
         *   - a curve that does not belong to the key type, which RFC 9053 §7.1 says to reject;
         *   - a coordinate, or the `pub` of an ML-DSA key, that does not have the length of its curve or algorithm
         *     (RFC 9053 §7.1.1: leading zeros are kept);
         *   - an EC2 key without crv or y (§7.1.1) and an OKP key without crv or with a y (§7.2);
         *   - a sign bit whose x is not on the curve;
         *   - an `alg` or a `key_ops` value that is not an integer in the Int range: kcoap knows none given as text,
         *     and dropping one would lift the restriction it puts on the key.
         */
        @Throws(KcoapException::class)
        public fun fromCbor(map: CborMap): CoseKey {
            if (map.hasDuplicateKeys()) throw CborException("COSE_Key with the same label twice")
            val type = map[LABEL_KTY]?.asInt()?.let(CoseKeyType::fromValue)
                ?: throw CborException("COSE_Key has a missing or unsupported kty")
            if (map[if (type == CoseKeyType.AKP) LABEL_AKP_PRIV else LABEL_D] != null) {
                throw CborException("COSE_Key with its private part, where a public key belongs")
            }
            val kid = map[LABEL_KID]?.asBytes()
            val algorithm = map[LABEL_ALG]?.asInt()
            val operations = map[LABEL_KEY_OPS]?.asArray()?.items?.map(CborValue::asInt)?.toSet()
            if (type == CoseKeyType.AKP) {
                val pub = map[LABEL_AKP_PUB]?.asBytes() ?: throw CborException("AKP COSE_Key without pub")
                if (algorithm == null) throw CborException("AKP COSE_Key without alg")
                val length = akpAlgorithm(algorithm)?.keyType?.publicKeyLength
                if (length != null && pub.size != length) {
                    throw CborException("AKP COSE_Key pub has ${pub.size} bytes, alg $algorithm needs $length")
                }
                return CoseKey(type, curve = null, pub, y = null, kid, algorithm, operations)
            }
            val curve = map[LABEL_CRV]?.let { value ->
                CoseCurve.fromValue(value.asInt()) ?: throw CborException("Unsupported COSE curve ${value.asInt()}")
            } ?: throw CborException("$type COSE_Key without crv")
            if (type != keyTypeOf(curve)) throw CborException("$type COSE_Key with curve $curve")
            val x = map[LABEL_X]?.asBytes() ?: throw CborException("COSE_Key without x")
            checkCoordinate("x", x, curve)
            if (type == CoseKeyType.OKP) {
                if (map[LABEL_Y] != null) throw CborException("OKP COSE_Key with y")
                return CoseKey(type, curve, x, y = null, kid, algorithm, operations)
            }
            val y = when (val value = map[LABEL_Y]) {
                null -> throw CborException("EC2 COSE_Key without y")
                is CborBytes -> value.bytes.also { checkCoordinate("y", it, curve) }
                is CborBool -> coordinateWithSignBit(curve, x, isOdd = value.value)
                else -> throw CborException("COSE_Key y must be a byte string or a sign bit")
            }
            return CoseKey(type, curve, x, y, kid, algorithm, operations)
        }

        /**
         * The algorithm of an AKP key whose `alg` is [id]. Those of the other key types are none for it: RFC 9053 §2.1
         * and §2.2 say which type they need.
         */
        private fun akpAlgorithm(id: Int?): SignatureAlgorithm? = AKP_ALGORITHMS.firstOrNull { it.coseId == id }

        /** The key type of [curve] (RFC 9053 §7.1, Table 18). */
        private fun keyTypeOf(curve: CoseCurve): CoseKeyType = when (curve) {
            CoseCurve.P_256, CoseCurve.P_384 -> CoseKeyType.EC2
            CoseCurve.X25519, CoseCurve.X448, CoseCurve.ED25519 -> CoseKeyType.OKP
        }

        private fun checkCoordinate(name: String, bytes: ByteArray, curve: CoseCurve) {
            val publicKeyLength = curve.keyType.publicKeyLength
            // The raw form of an EC2 key is 04 || x || y.
            val length = if (keyTypeOf(curve) == CoseKeyType.EC2) (publicKeyLength - 1) / 2 else publicKeyLength
            if (bytes.size != length) {
                throw CborException("COSE_Key $name has ${bytes.size} bytes, $curve needs $length")
            }
        }

        /** The y-coordinate of the point x on [curve] whose y has the parity [isOdd] (SEC 1 v2 §2.3.4). */
        private fun coordinateWithSignBit(curve: CoseCurve, x: ByteArray, isOdd: Boolean): ByteArray {
            val compressed = byteArrayOf(if (isOdd) 3 else 2) + x
            val point = try {
                Sec1.decompress(curve.keyType, compressed)
            } catch (_: IllegalArgumentException) {
                throw CborException("COSE_Key x is not a coordinate of a point on $curve")
            }
            return point.copyOfRange(1 + x.size, point.size)
        }
    }
}

/** The identifier that names the curve too (RFC 9864 §4.2.1). Those of ML-DSA have always named the parameter set. */
internal val SignatureAlgorithm.fullySpecifiedCoseId: Int
    get() = when (this) {
        SignatureAlgorithm.ES256 -> -9 // ESP256
        SignatureAlgorithm.ES384 -> -51 // ESP384
        SignatureAlgorithm.EDDSA -> -19 // Ed25519
        SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87 -> coseId
    }
