package dev.kcoap.crypto.pq

import dev.kcoap.crypto.KeyType
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters

/** The expanded private key of a [seed], by Bouncy Castle: `dk` (FIPS 203 §7.1) or `sk` (FIPS 204 Algorithm 24). */
internal fun expandWithBouncyCastle(type: KeyType, seed: ByteArray): ByteArray = when (type) {
    KeyType.ML_KEM_512 -> expandedMlKem(MLKEMParameters.ml_kem_512, seed)
    KeyType.ML_KEM_768 -> expandedMlKem(MLKEMParameters.ml_kem_768, seed)
    KeyType.ML_KEM_1024 -> expandedMlKem(MLKEMParameters.ml_kem_1024, seed)
    KeyType.ML_DSA_44 -> expandedMlDsa(MLDSAParameters.ml_dsa_44, seed)
    KeyType.ML_DSA_65 -> expandedMlDsa(MLDSAParameters.ml_dsa_65, seed)
    KeyType.ML_DSA_87 -> expandedMlDsa(MLDSAParameters.ml_dsa_87, seed)
    else -> throw IllegalArgumentException("$type has no expanded form")
}

private fun expandedMlKem(parameters: MLKEMParameters, seed: ByteArray): ByteArray =
    MLKEMPrivateKeyParameters(parameters, seed.copyOf())
        .withPreferredFormat(MLKEMPrivateKeyParameters.EXPANDED_KEY)
        .encoded

private fun expandedMlDsa(parameters: MLDSAParameters, seed: ByteArray): ByteArray =
    MLDSAPrivateKeyParameters(parameters, seed.copyOf())
        .withPreferredFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY)
        .encoded
