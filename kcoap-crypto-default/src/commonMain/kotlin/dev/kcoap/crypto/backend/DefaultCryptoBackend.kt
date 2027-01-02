package dev.kcoap.crypto.backend

import dev.kcoap.common.constantTimeEquals
import dev.kcoap.common.wipe
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.AeadAuthenticationException
import dev.kcoap.crypto.AesBlockCipher
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.Sec1
import dev.kcoap.crypto.Shake256
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyAlgorithm
import dev.whyoleg.cryptography.CryptographyAlgorithmId
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.CryptographySystem
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.AES
import dev.whyoleg.cryptography.algorithms.ChaCha20Poly1305
import dev.whyoleg.cryptography.algorithms.Digest
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDH
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.EdDSA
import dev.whyoleg.cryptography.algorithms.HMAC
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.XDH
import dev.whyoleg.cryptography.operations.IvAuthenticatedCipher
import dev.whyoleg.cryptography.operations.SignatureVerifier

/**
 * [CryptoBackend] on cryptography-kotlin: JCA on JVM/Android, CryptoKit and CommonCrypto on Apple,
 * OpenSSL on Linux, WebCrypto in browsers and Node.js.
 *
 * Offers everything the classical EDHOC suites and OSCORE need: SHA-2, SHAKE256 (common code),
 * HMAC, AES-CCM (common code on the platform AES block), AES-GCM, ChaCha20/Poly1305, X25519, Ed25519,
 * and P-256/P-384 for ECDH and ECDSA, as far as the platform has them. Post-quantum algorithms come
 * from `PostQuantumCryptoBackend` of kcoap-crypto-pq on every target, or on the JVM and Android from
 * `BouncyCastleCryptoBackend` of kcoap-crypto-bc.
 *
 * The code is the same on every platform; what differs is only what the provider offers, and the
 * backend adapts by capability, never by platform:
 * - The AES block under CCM comes from AES-ECB when the provider has it and from AES-CTR otherwise
 *   (WebCrypto has no ECB); see [PlatformAesBlock].
 * - P-256 and P-384 keys arrive uncompressed, as the [CryptoBackend] contract has them; protocol code
 *   expands compressed points with [Sec1]. This backend also accepts compressed ones, which it expands
 *   with [Sec1] before any provider sees them, since not every platform takes them.
 * - What the platform lacks is reported as [UnsupportedAlgorithmException] when it is asked for, and
 *   the `supports` members ask in advance: ChaCha20/Poly1305 on WebCrypto, 192-bit AES keys in
 *   Chromium, X25519 and Ed25519 in browsers that predate them. Some platforms name an algorithm and
 *   fail only when it is used (Android before 10, for ChaCha20/Poly1305), so when a platform call fails the
 *   backend tries the algorithm once on input of its own, and a missing algorithm is never taken for a
 *   forged message or signature.
 * - Other platform failures leave as exceptions, also where the platform's own are not Kotlin
 *   exceptions (WebCrypto), so protocol code can turn them into protocol errors. The platform's own
 *   exception is the cause.
 *
 * The `supports` members probe once per instance and memoize the answer (docs/adr/0001-crypto-capabilities.md):
 * the first question about an algorithm runs its operations on throwaway keys, and every later one is a
 * lookup, however many callers ask at once.
 *
 * Private keys are [SoftwarePrivateKey]s holding raw key material in memory. The copies of it that the
 * platform takes or hands out are wiped once the platform is done with them; the platform's own key objects
 * cannot be wiped.
 *
 * The class is final (docs/adr/0002-delegation-not-subclassing.md). To change or add operations, wrap it in a
 * decorator, `class MyBackend(d: CryptoBackend) : CryptoBackend by d`, as `PostQuantumCryptoBackend` adds
 * ML-KEM and ML-DSA. A decorator overrides the `supports` members of what it changes or adds: the delegate
 * answers them by probing its own operations, never the decorator's.
 *
 * No cryptography-kotlin type is part of this module's public API, so the API does not follow
 * cryptography-kotlin's releases. The provider is always the platform's default one.
 */
public class DefaultCryptoBackend internal constructor(
    private val provider: CryptographyProvider,
) : CryptoBackend {
    /** A backend on the platform's default provider: JCA, CryptoKit and CommonCrypto, OpenSSL or WebCrypto. */
    public constructor() : this(CryptographyProvider.Default)

    /** The answers of the `supports` members; internal so that tests can see what it holds. */
    internal val capabilities: CapabilityMemo = CapabilityMemo()

    /** Probed once per instance: an AEAD under a throwaway key encrypts a message and decrypts it again. */
    override suspend fun supports(algorithm: AeadAlgorithm): Boolean =
        capabilities.answer(algorithm) { probe(algorithm) }

    /** Probed once per instance: a generated key pair, and key agreement for the Diffie-Hellman types. */
    override suspend fun supports(type: KeyType): Boolean = capabilities.answer(type) { probe(type) }

    /** Probed once per instance: a generated key pair signs and verifies an empty message. */
    override suspend fun supports(algorithm: SignatureAlgorithm): Boolean =
        capabilities.answer(algorithm) { probe(algorithm) }

    /** Probed once per instance; this backend has no KEM, so the answer is false (a decorator may add one). */
    override suspend fun supports(algorithm: KemAlgorithm): Boolean =
        capabilities.answer(algorithm) { probe(algorithm) }

    /** Probed once per instance: the digest, and the HMAC of a SHA-2 hash. */
    override suspend fun supports(algorithm: HashAlgorithm): Boolean =
        capabilities.answer(algorithm) { probe(algorithm) }

    // The interface's probes, which call this instance's operations.
    private suspend fun probe(algorithm: AeadAlgorithm): Boolean = super.supports(algorithm)
    private suspend fun probe(type: KeyType): Boolean = super.supports(type)
    private suspend fun probe(algorithm: SignatureAlgorithm): Boolean = super.supports(algorithm)
    private suspend fun probe(algorithm: KemAlgorithm): Boolean = super.supports(algorithm)
    private suspend fun probe(algorithm: HashAlgorithm): Boolean = super.supports(algorithm)

    override suspend fun randomBytes(size: Int): ByteArray = CryptographySystem.getDefaultRandom().nextBytes(size)

    override suspend fun digest(algorithm: HashAlgorithm, data: ByteArray): ByteArray =
        if (algorithm == HashAlgorithm.SHAKE256) {
            Shake256.digest(data, algorithm.outputLength)
        } else {
            using(PlatformOperation.Hashing(algorithm)) { hash(algorithm, data) }
        }

    override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray =
        using(PlatformOperation.Authentication(algorithm)) { authenticate(algorithm, key, data) }

    /** AES-ECB on single blocks where the provider has it, otherwise AES-CTR; see [PlatformAesBlock]. */
    override suspend fun aesBlockCipher(key: ByteArray): AesBlockCipher {
        PlatformAesBlock.checkKey(key)
        val operation = PlatformOperation.BlockEncryption(key.size)
        val cipher = using(operation) { PlatformAesBlock.create(provider, key) }
        return object : AesBlockCipher {
            override suspend fun encryptBlock(block: ByteArray) = using(operation) { cipher.encryptBlock(block) }
            override suspend fun encryptBlocks(blocks: ByteArray) = using(operation) { cipher.encryptBlocks(blocks) }
            override suspend fun cbcMac(state: ByteArray, blocks: ByteArray) =
                using(operation) { cipher.cbcMac(state, blocks) }
        }
    }

    override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
        if (algorithm.isAesCcm) return super.aead(algorithm, key)
        require(key.size == algorithm.keyLength) { "$algorithm needs a ${algorithm.keyLength}-byte key, got ${key.size}" }
        val cipher = using(PlatformOperation.Sealing(algorithm)) { cipher(algorithm, key) }
        return PlatformAead(algorithm, cipher)
    }

    override suspend fun generateKeyPair(type: KeyType): KeyPair =
        using(PlatformOperation.KeyGeneration(type)) { generate(type) }

    /**
     * Imports what passes the checks of [CryptoBackend.importKeyPair], once the two halves are known to belong
     * together. That costs a few key operations per import: a signature and its verification for a type with
     * signatures, P-256 and P-384 included, since an agreement cannot tell a point from its negative, and otherwise an
     * agreement with a fresh key from both sides.
     *
     * This backend cannot use ML-KEM and ML-DSA keys and so cannot check them either: a pair is kept as it is, for a
     * decorator that adds these algorithms and imports through this one.
     *
     * @throws IllegalArgumentException when the halves do not belong together, or when the platform fails at comparing
     *   them; the cause is then what it said.
     * @throws UnsupportedAlgorithmException when the platform lacks [type], such as X25519 in a browser that predates
     *   it, since the pair could be neither checked nor used.
     */
    override suspend fun importKeyPair(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair {
        val pair = super.importKeyPair(type, privateKey, publicKey)
        try {
            checkBelongTogether(pair)
            return pair
        } catch (e: Throwable) {
            pair.privateKey.destroy()
            throw e
        }
    }

    private suspend fun checkBelongTogether(pair: KeyPair) {
        val belongTogether = try {
            when (pair.type) {
                KeyType.ED25519 -> signsFor(SignatureAlgorithm.EDDSA, pair)
                KeyType.P256 -> signsFor(SignatureAlgorithm.ES256, pair)
                KeyType.P384 -> signsFor(SignatureAlgorithm.ES384, pair)
                KeyType.X25519, KeyType.X448 -> agreesFor(pair)
                else -> true
            }
        } catch (e: Throwable) {
            if (e is UnsupportedAlgorithmException || !isPlatformFailure(e)) throw e
            // One of the halves is no key, such as an Ed25519 one that encodes no point, or the platform was busy: only
            // what it said can tell.
            throw IllegalArgumentException("The platform refused the ${pair.type} key pair: ${e.message}", e)
        }
        require(belongTogether) { "The ${pair.type} private key does not belong to the public key" }
    }

    private suspend fun signsFor(algorithm: SignatureAlgorithm, pair: KeyPair): Boolean {
        val message = "kcoap key pair check".encodeToByteArray()
        val signature = try {
            sign(algorithm, pair.privateKey, message)
        } catch (e: UnsupportedAlgorithmException) {
            // A platform with ECDH and without ECDSA still uses the pair for agreements.
            if (pair.type == KeyType.ED25519) throw e
            return agreesFor(pair)
        }
        return verify(algorithm, pair.publicKey, message, signature)
    }

    private suspend fun agreesFor(pair: KeyPair): Boolean {
        val other = generateKeyPair(pair.type)
        try {
            val ours = keyAgreement(pair.privateKey, other.publicKey)
            val theirs = keyAgreement(other.privateKey, pair.publicKey)
            return constantTimeEquals(ours, theirs).also {
                ours.wipe()
                theirs.wipe()
            }
        } finally {
            other.privateKey.destroy()
        }
    }

    override suspend fun keyAgreement(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray {
        val type = privateKey.type
        return privateKey.withRawKey { raw ->
            val peer = checkedPublicKey(type, peerPublicKey)
            val secret = using(PlatformOperation.KeyAgreement(type)) { agree(type, raw, privateKey.publicHalf, peer) }
            // RFC 7748 §6.1, §6.2: a peer key of low order gives zeros whatever the private key, and some platforms
            // return them. A P-256 or P-384 key that passed the check has the order of the curve.
            if (type == KeyType.X25519 || type == KeyType.X448) {
                require(!constantTimeEquals(secret, ByteArray(secret.size))) { "The $type public key has a low order" }
            }
            secret
        }
    }

    override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray {
        require(privateKey.type == algorithm.keyType) { "$algorithm needs a ${algorithm.keyType} key, got ${privateKey.type}" }
        return privateKey.withRawKey { raw ->
            using(PlatformOperation.Signing(algorithm)) { signature(algorithm, raw, privateKey.publicHalf, data) }
        }
    }

    override suspend fun verify(
        algorithm: SignatureAlgorithm,
        publicKey: ByteArray,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val operation = PlatformOperation.Signing(algorithm)
        // The key is checked and decoded outside the try: a malformed key is a caller error, not a bad signature.
        val checkedKey = checkedPublicKey(algorithm.keyType, publicKey)
        val verifier = using(operation) { verifier(algorithm, checkedKey) }
        if (signature.size != algorithm.signatureLength) return false
        return try {
            verifier.tryVerifySignature(data, signature)
        } catch (e: Throwable) {
            if (!isPlatformFailure(e)) throw e
            if (!runs(operation)) throw UnsupportedAlgorithmException(algorithm.name, e)
            // Some platforms report a structurally invalid signature (say, R not on the curve) by throwing, and do so
            // every time. One that was busy for a moment answers now: a false cannot say why, and would call a valid
            // signature a forgery.
            try {
                verifier.tryVerifySignature(data, signature)
            } catch (again: Throwable) {
                if (!isPlatformFailure(again)) throw again
                false
            }
        }
    }

    // What the platform's failures mean. The platforms do not say: JCA looks an engine up when it is first used, so a
    // missing one and a refused input both show up in the middle of an operation, as exceptions of any type.

    /**
     * Runs [block], a call into the platform that is an [operation]. A failure is [UnsupportedAlgorithmException] when
     * the platform cannot run the operation at all ([runs]), and otherwise an exception about this input
     * ([asException]); either way it keeps what the platform said.
     */
    private suspend inline fun <T> using(operation: PlatformOperation, block: () -> T): T = try {
        block()
    } catch (e: Throwable) {
        if (e is UnsupportedAlgorithmException || !isPlatformFailure(e)) throw e
        if (!runs(operation)) throw UnsupportedAlgorithmException(operation.algorithm, e)
        throw asException(e, operation.algorithm)
    }

    /**
     * Whether the platform runs [operation], found out at most once, when a call of that kind first fails. No is an
     * answer only when a second attempt fails too, so a device that is busy for a moment does not lose the algorithm
     * for the lifetime of this backend.
     */
    private suspend fun runs(operation: PlatformOperation): Boolean =
        capabilities.answer(operation) { succeeds(operation) || succeeds(operation) }

    private suspend fun succeeds(operation: PlatformOperation): Boolean = try {
        operation.rehearse(this)
        true
    } catch (e: Throwable) {
        if (!isPlatformFailure(e)) throw e
        false
    }

    private suspend inline fun withFreshKey(type: KeyType, use: (raw: ByteArray, publicKey: ByteArray) -> Unit) {
        val pair = generate(type)
        try {
            pair.privateKey.withRawKey { raw -> use(raw, pair.publicKey) }
        } finally {
            pair.privateKey.destroy()
        }
    }

    // The platform's operations as they are, with the platform's own exceptions.

    private suspend fun hash(algorithm: HashAlgorithm, data: ByteArray): ByteArray =
        platform(algorithm.sha2Id()).hasher().hash(data)

    private suspend fun authenticate(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray =
        platform(HMAC)
            .keyDecoder(algorithm.sha2Id())
            .decodeFromByteArray(HMAC.Key.Format.RAW, key)
            .signatureGenerator()
            .generateSignature(data)

    private suspend fun cipher(algorithm: AeadAlgorithm, key: ByteArray): IvAuthenticatedCipher = when (algorithm) {
        AeadAlgorithm.A128GCM, AeadAlgorithm.A192GCM, AeadAlgorithm.A256GCM ->
            platform(AES.GCM).keyDecoder().decodeFromByteArray(AES.Key.Format.RAW, key).cipher(tagSize = 128.bits)

        AeadAlgorithm.CHACHA20_POLY1305 ->
            platform(ChaCha20Poly1305).keyDecoder().decodeFromByteArray(ChaCha20Poly1305.Key.Format.RAW, key).cipher()

        else -> throw UnsupportedAlgorithmException(algorithm.name)
    }

    private suspend fun generate(type: KeyType): KeyPair = when (type) {
        KeyType.X25519, KeyType.X448 -> {
            val pair = platform(XDH).keyPairGenerator(type.xdhCurve()).generateKey()
            softwarePairOf(
                type,
                pair.publicKey.encodeToByteArray(XDH.PublicKey.Format.RAW),
                pair.privateKey.encodeToByteArray(XDH.PrivateKey.Format.RAW),
            )
        }

        KeyType.ED25519 -> {
            val pair = platform(EdDSA).keyPairGenerator(EdDSA.Curve.Ed25519).generateKey()
            softwarePairOf(
                type,
                pair.publicKey.encodeToByteArray(EdDSA.PublicKey.Format.RAW),
                pair.privateKey.encodeToByteArray(EdDSA.PrivateKey.Format.RAW),
            )
        }

        KeyType.P256, KeyType.P384 -> {
            val pair = platform(ECDH).keyPairGenerator(type.ecCurve()).generateKey()
            softwarePairOf(
                type,
                pair.publicKey.encodeToByteArray(EC.PublicKey.Format.RAW),
                pair.privateKey.encodeToByteArray(EC.PrivateKey.Format.RAW),
            )
        }

        else -> throw UnsupportedAlgorithmException(type.name)
    }

    private suspend fun agree(
        type: KeyType,
        raw: ByteArray,
        publicKey: ByteArray?,
        peerPublicKey: ByteArray,
    ): ByteArray = when (type) {
        KeyType.X25519, KeyType.X448 -> {
            val xdh = platform(XDH)
            val own = xdh.privateKeyDecoder(type.xdhCurve()).decodeFromByteArray(XDH.PrivateKey.Format.RAW, raw)
            val peer = xdh.publicKeyDecoder(type.xdhCurve()).decodeFromByteArray(XDH.PublicKey.Format.RAW, peerPublicKey)
            own.sharedSecretGenerator().generateSharedSecretToByteArray(peer)
        }

        KeyType.P256, KeyType.P384 -> {
            val ecdh = platform(ECDH)
            val own = ecPrivateKey(ecdh, type, raw, publicKey)
            val peer = ecdh.publicKeyDecoder(type.ecCurve()).decodeFromByteArray(EC.PublicKey.Format.RAW, peerPublicKey)
            own.sharedSecretGenerator().generateSharedSecretToByteArray(peer)
        }

        else -> throw UnsupportedAlgorithmException(type.name)
    }

    private suspend fun signature(
        algorithm: SignatureAlgorithm,
        raw: ByteArray,
        publicKey: ByteArray?,
        data: ByteArray,
    ): ByteArray = when (algorithm) {
        SignatureAlgorithm.EDDSA ->
            platform(EdDSA).privateKeyDecoder(EdDSA.Curve.Ed25519)
                .decodeFromByteArray(EdDSA.PrivateKey.Format.RAW, raw)
                .signatureGenerator()
                .generateSignature(data)

        SignatureAlgorithm.ES256, SignatureAlgorithm.ES384 ->
            ecPrivateKey(platform(ECDSA), algorithm.keyType, raw, publicKey)
                .signatureGenerator(algorithm.ecdsaDigest(), ECDSA.SignatureFormat.RAW)
                .generateSignature(data)

        else -> throw UnsupportedAlgorithmException(algorithm.name)
    }

    /**
     * The P-256 or P-384 private key [raw] as a key of [ec]. WebKit imports none without its public half, so what the
     * platform refuses is tried once more together with [publicKey], if that is known.
     */
    private suspend fun <P : EC.PublicKey, K : EC.PrivateKey<P>> ecPrivateKey(
        ec: EC<P, K, *>,
        type: KeyType,
        raw: ByteArray,
        publicKey: ByteArray?,
    ): K {
        val decoder = ec.privateKeyDecoder(type.ecCurve())
        return try {
            decoder.decodeFromByteArray(EC.PrivateKey.Format.RAW, raw)
        } catch (e: Throwable) {
            if (publicKey == null || !isPlatformFailure(e)) throw e
            val withPublicKey = pkcs8Of(type, raw, checkedPublicKey(type, publicKey))
            try {
                decoder.decodeFromByteArray(EC.PrivateKey.Format.DER, withPublicKey)
            } finally {
                withPublicKey.wipe()
            }
        }
    }

    private suspend fun verifier(algorithm: SignatureAlgorithm, publicKey: ByteArray): SignatureVerifier =
        when (algorithm) {
            SignatureAlgorithm.EDDSA ->
                platform(EdDSA).publicKeyDecoder(EdDSA.Curve.Ed25519)
                    .decodeFromByteArray(EdDSA.PublicKey.Format.RAW, publicKey)
                    .signatureVerifier()

            SignatureAlgorithm.ES256, SignatureAlgorithm.ES384 ->
                platform(ECDSA).publicKeyDecoder(algorithm.keyType.ecCurve())
                    .decodeFromByteArray(EC.PublicKey.Format.RAW, publicKey)
                    .signatureVerifier(algorithm.ecdsaDigest(), ECDSA.SignatureFormat.RAW)

            else -> throw UnsupportedAlgorithmException(algorithm.name)
        }

    /**
     * The provider's implementation of [id], or [UnsupportedAlgorithmException] when the platform has
     * none, as WebCrypto has no ChaCha20/Poly1305.
     */
    private fun <A : CryptographyAlgorithm> platform(id: CryptographyAlgorithmId<A>): A =
        provider.getOrNull(id) ?: throw UnsupportedAlgorithmException(id.name)

    private inner class PlatformAead(private val algorithm: AeadAlgorithm, private val cipher: IvAuthenticatedCipher) : Aead {
        private val operation = PlatformOperation.Sealing(algorithm)

        override val tagLength: Int get() = algorithm.tagLength
        override val nonceLength: Int get() = algorithm.nonceLength

        override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
            require(nonce.size == nonceLength) { "Nonce must be $nonceLength bytes, got ${nonce.size}" }
            return using(operation) { cipher.seal(nonce, plaintext, associatedData) }
        }

        override suspend fun decrypt(nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
            require(nonce.size == nonceLength) { "Nonce must be $nonceLength bytes, got ${nonce.size}" }
            if (ciphertext.size < tagLength) throw AeadAuthenticationException()
            return try {
                cipher.open(nonce, ciphertext, associatedData)
            } catch (e: Throwable) {
                if (!isPlatformFailure(e)) throw e
                if (!runs(operation)) throw UnsupportedAlgorithmException(algorithm.name, e)
                // Platform providers signal tag failure with provider-specific exception types.
                throw AeadAuthenticationException(e)
            }
        }
    }

    /**
     * Something the platform's cryptography does or does not do. When a call into the platform fails, the backend
     * asks whether the operation runs at all, and keeps the answer in its [CapabilityMemo], whose question this is.
     * The answers of `supports` are kept there too, under the algorithms themselves.
     *
     * Each operation has its own [rehearse], and there is no function that knows them all: a JavaScript bundle then
     * holds only what the application uses, which with OSCORE alone is no key agreement and no signature.
     */
    private sealed interface PlatformOperation {
        /** The algorithm, as an `UnsupportedAlgorithmException` names it. */
        val algorithm: String

        /**
         * Runs the operation on fresh keys and valid input, straight on the platform of [backend]: it must not come
         * back to [using], which would ask [runs] about the same operation. Keys and nonces are random, since a
         * platform may refuse a nonce it saw under the same key (JCA does, and pools its engines).
         */
        suspend fun rehearse(backend: DefaultCryptoBackend)

        data class Sealing(val aead: AeadAlgorithm) : PlatformOperation {
            override val algorithm: String get() = aead.name

            override suspend fun rehearse(backend: DefaultCryptoBackend) {
                val cipher = backend.cipher(aead, backend.randomBytes(aead.keyLength))
                val nonce = backend.randomBytes(aead.nonceLength)
                cipher.open(nonce, cipher.seal(nonce, MESSAGE, MESSAGE), MESSAGE)
            }
        }

        data class BlockEncryption(val keyLength: Int) : PlatformOperation {
            override val algorithm: String get() = "AES-${8 * keyLength}"

            override suspend fun rehearse(backend: DefaultCryptoBackend) {
                PlatformAesBlock.create(backend.provider, backend.randomBytes(keyLength)).encryptBlock(MESSAGE)
            }
        }

        data class KeyGeneration(val type: KeyType) : PlatformOperation {
            override val algorithm: String get() = type.name

            override suspend fun rehearse(backend: DefaultCryptoBackend) {
                backend.generate(type).privateKey.destroy()
            }
        }

        data class KeyAgreement(val type: KeyType) : PlatformOperation {
            override val algorithm: String get() = type.name

            override suspend fun rehearse(backend: DefaultCryptoBackend) {
                backend.withFreshKey(type) { raw, publicKey -> backend.agree(type, raw, publicKey, publicKey).wipe() }
            }
        }

        data class Signing(val signature: SignatureAlgorithm) : PlatformOperation {
            override val algorithm: String get() = signature.name

            override suspend fun rehearse(backend: DefaultCryptoBackend) {
                backend.withFreshKey(signature.keyType) { raw, publicKey ->
                    val signed = backend.signature(signature, raw, publicKey, MESSAGE)
                    check(backend.verifier(signature, publicKey).tryVerifySignature(MESSAGE, signed)) {
                        "$signature does not verify its own signature"
                    }
                }
            }
        }

        data class Hashing(val hash: HashAlgorithm) : PlatformOperation {
            override val algorithm: String get() = hash.name

            override suspend fun rehearse(backend: DefaultCryptoBackend) {
                backend.hash(hash, MESSAGE)
            }
        }

        data class Authentication(val hash: HashAlgorithm) : PlatformOperation {
            override val algorithm: String get() = "HMAC-${hash.name}"

            override suspend fun rehearse(backend: DefaultCryptoBackend) {
                backend.authenticate(hash, backend.randomBytes(32), MESSAGE)
            }
        }
    }

    private companion object {
        /** What a rehearsal encrypts, signs or hashes. */
        val MESSAGE = ByteArray(16)

        fun HashAlgorithm.sha2Id(): CryptographyAlgorithmId<Digest> = when (this) {
            HashAlgorithm.SHA_256 -> SHA256
            HashAlgorithm.SHA_384 -> SHA384
            HashAlgorithm.SHAKE256 -> throw UnsupportedAlgorithmException("HMAC-SHAKE256")
        }

        fun SignatureAlgorithm.ecdsaDigest(): CryptographyAlgorithmId<Digest> =
            if (this == SignatureAlgorithm.ES384) SHA384 else SHA256

        fun KeyType.xdhCurve(): XDH.Curve = if (this == KeyType.X448) XDH.Curve.X448 else XDH.Curve.X25519

        fun KeyType.ecCurve(): EC.Curve = when (this) {
            KeyType.P256 -> EC.Curve.P256
            KeyType.P384 -> EC.Curve.P384
            else -> throw UnsupportedAlgorithmException(name)
        }

        /**
         * [key] as the platform takes it: of the right length and, for P-256 and P-384, on the curve and
         * uncompressed. Platforms check less, later or not at all, and some report a point off the curve only when a
         * signature is verified, where it looks like a wrong signature.
         */
        fun checkedPublicKey(type: KeyType, key: ByteArray): ByteArray = when (type) {
            KeyType.P256, KeyType.P384 -> Sec1.uncompressed(type, key)
            KeyType.X25519, KeyType.X448, KeyType.ED25519 -> {
                require(key.size == type.publicKeyLength) {
                    "$type public key must be ${type.publicKeyLength} bytes, got ${key.size}"
                }
                key
            }

            else -> throw UnsupportedAlgorithmException(type.name)
        }

        // Caller-supplied nonces are required: OSCORE and EDHOC derive them deterministically
        // (RFC 8613 §5.2, RFC 9528 §5), and uniqueness comes from sequence numbers, not random IVs.
        @OptIn(DelicateCryptographyApi::class)
        suspend fun IvAuthenticatedCipher.seal(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray =
            encryptWithIv(nonce, plaintext, associatedData)

        @OptIn(DelicateCryptographyApi::class)
        suspend fun IvAuthenticatedCipher.open(nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray =
            decryptWithIv(nonce, ciphertext, associatedData)
    }
}
