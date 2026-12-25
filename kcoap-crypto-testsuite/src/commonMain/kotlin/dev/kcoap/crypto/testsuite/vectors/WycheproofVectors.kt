// A subset of Project Wycheproof's test vectors (https://github.com/C2SP/wycheproof, commit
// cb2308fa39a7451e03405ef4796d62dc9924d82d, testvectors_v1), changed in form only: chosen by
// tools/gen_wycheproof_vectors.py, which lists the cases, and written as Kotlin, with the public key of each private
// key added. Do not edit by hand.
//
// Copyright 2016-2026 The Wycheproof Authors. Licensed under the Apache License, Version 2.0; you may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0, and it is this repository's LICENSE file too.
package dev.kcoap.crypto.testsuite.vectors

import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm

/** An AEAD's ciphertext and tag, [sealed], which opens to [plaintext] or, unless [isValid], does not open. */
internal class WycheproofSealing(
    val name: String,
    val algorithm: AeadAlgorithm,
    val key: String,
    val nonce: String,
    val associatedData: String,
    val plaintext: String,
    val sealed: String,
    val isValid: Boolean,
)

/** A key agreement with [peerPublicKey]; without a [sharedSecret], the peer's key must be refused. */
internal class WycheproofAgreement(
    val name: String,
    val type: KeyType,
    val privateKey: String,
    val publicKey: String,
    val peerPublicKey: String,
    val sharedSecret: String?,
)

/** A signature in COSE's encoding, `r || s` for ECDSA, and whether it verifies. */
internal class WycheproofSignature(
    val name: String,
    val algorithm: SignatureAlgorithm,
    val publicKey: String,
    val message: String,
    val signature: String,
    val isValid: Boolean,
)

/** AES-CCM, AES-GCM and ChaCha20/Poly1305. */
internal val WYCHEPROOF_SEALINGS: List<WycheproofSealing> = listOf(
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 236",
        algorithm = AeadAlgorithm.AES_CCM_64_128_128,
        key = "8cdb7f6789271a6ef3e06461e90eaa0e",
        nonce = "7c0d6bceba282e",
        associatedData = "fbc4f4a52ecb4caa",
        plaintext = "",
        sealed = "50b12c1fa4dc4b2dc4dd0eb152db419e",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 239",
        algorithm = AeadAlgorithm.AES_CCM_64_128_128,
        key = "6a5b3b57f83cac23ebbb97a60f9c13c3",
        nonce = "64c01842e73e74",
        associatedData = "",
        plaintext = "7dab0c473473df8d3012c3fdf093f00709",
        sealed = "fb8f964065718f939010ea5e5da327cddbedd349c374c3d0db1ac36f11b1506d2c",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 266",
        algorithm = AeadAlgorithm.AES_CCM_16_128_128,
        key = "268c961a4fa54c214a2af8fe76a277cc",
        nonce = "f13443da0e412f1cc7a90165c6",
        associatedData = "4fad12b402c58029",
        plaintext = "",
        sealed = "be58071342c9348baf78104e2258e616",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 267",
        algorithm = AeadAlgorithm.AES_CCM_16_128_128,
        key = "7c5aa1cd2fc171d5bb91ee74f31e1a63",
        nonce = "70a2a5303734517827faa7ee78",
        associatedData = "",
        plaintext = "4bd1d3427e0735a08f475bc73ec3648c",
        sealed = "9ab61214ea6611510706315f0fc9bd65a2b3fc3c1349cbfd9ded7cc32effb389",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 270",
        algorithm = AeadAlgorithm.AES_CCM_16_128_128,
        key = "30829416d80d4b6dd91a16c4694c5acd",
        nonce = "8bc7ecd5bde196b72319de6b77",
        associatedData = "970fe65b7789a555",
        plaintext = "4a3122f801d6638228fa0e30af3f36627a",
        sealed = "5125ed68afbd34bc00c73171ada31ee84a1da320c8bab525e375f37a3bba3e0eb9",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 308",
        algorithm = AeadAlgorithm.AES_CCM_64_128_256,
        key = "a57905b9eb31fbb1cc539639e670b2f1d12e277139b51a098cfebc1820fba1a4",
        nonce = "27cff76e28c613",
        associatedData = "dcd2f84ed0eafad0",
        plaintext = "",
        sealed = "0b21f50e206c0721c6c059f9207e6d3a",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 311",
        algorithm = AeadAlgorithm.AES_CCM_64_128_256,
        key = "123680a35c43cf618c69f281298199e54e40080e16577f310f096e367ee3cd40",
        nonce = "feea3f0f2d0eca",
        associatedData = "",
        plaintext = "33ee630f34588dc68f8f439fa319f4ef1e",
        sealed = "0b9f38dea9dd82656fc1c2e1651b12e1c103798b2baaf5af45e67a716c7b2a2a17",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 338",
        algorithm = AeadAlgorithm.AES_CCM_16_128_256,
        key = "f99f2720f03ec3a9d0dad37e3a915bea3a11cba4bb0f60cd8f542b330163bcd0",
        nonce = "7e0f99a048b6e2879720fe4318",
        associatedData = "94ba977e74455ed8",
        plaintext = "",
        sealed = "cdc3bef39ea53af680199e362609dc29",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 339",
        algorithm = AeadAlgorithm.AES_CCM_16_128_256,
        key = "505b26d166a6ebd3db69cf12bee25b73651d0d332d0fb248b50ce9a1fb3a13f1",
        nonce = "fb04f7bb3cd382cbc0893719aa",
        associatedData = "",
        plaintext = "ae8bb1cbc92c73e73e59a0d7a9d7f528",
        sealed = "4335b708f27d1c1b4d6e985f18aba7c5069ee6f5279dab73593e11440d239eb8",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_ccm tcId 342",
        algorithm = AeadAlgorithm.AES_CCM_16_128_256,
        key = "004c6ca04078bdfd557f915025a8ec93b5368b86caf3d657432a5e1d1cef9917",
        nonce = "999d95edb925e7744e32874009",
        associatedData = "082c1433bb64e110",
        plaintext = "0552fcb52c498d91b89897ae6f640e1f5a",
        sealed = "5b4708b72b68466639e4b5f3d3da1d1e84f7f0c0e0c01bf772cbd90cb98093dfb8",
        isValid = true,
    ),
    // valid: Ktv
    WycheproofSealing(
        name = "aes_gcm tcId 1",
        algorithm = AeadAlgorithm.A128GCM,
        key = "5b9604fe14eadba931b0ccf34843dab9",
        nonce = "028318abc1824029138141a2",
        associatedData = "",
        plaintext = "001d0c231287c1182784554ca3a21908",
        sealed = "26073cc1d851beff176384dc9896d5ff0a3ea7a5487cb5f7d70fb6c58d038554",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_gcm tcId 4",
        algorithm = AeadAlgorithm.A128GCM,
        key = "bedcfb5a011ebc84600fcb296c15af0d",
        nonce = "438a547a94ea88dce46c6c85",
        associatedData = "",
        plaintext = "",
        sealed = "960247ba5cde02e41a313c4c0136edc3",
        isValid = true,
    ),
    // valid: SpecialCase (special case)
    WycheproofSealing(
        name = "aes_gcm tcId 39",
        algorithm = AeadAlgorithm.A128GCM,
        key = "00112233445566778899aabbccddeeff",
        nonce = "000000000000000000000000",
        associatedData = "",
        plaintext = "ebd4a3e10cf6d41c50aeae007563b072",
        sealed = "f62d84d649e56bc8cfedc5d74a51e2f7ffffffffffffffffffffffffffffffff",
        isValid = true,
    ),
    // invalid: ModifiedTag (Flipped bit 0 in tag)
    WycheproofSealing(
        name = "aes_gcm tcId 41",
        algorithm = AeadAlgorithm.A128GCM,
        key = "000102030405060708090a0b0c0d0e0f",
        nonce = "505152535455565758595a5b",
        associatedData = "",
        plaintext = "202122232425262728292a2b2c2d2e2f",
        sealed = "eb156d081ed6b6b55f4612f021d87b39d9847dbc326a06e988c77ad3863e6083",
        isValid = false,
    ),
    // invalid: ModifiedTag (msbs changed in tag)
    WycheproofSealing(
        name = "aes_gcm tcId 66",
        algorithm = AeadAlgorithm.A128GCM,
        key = "000102030405060708090a0b0c0d0e0f",
        nonce = "505152535455565758595a5b",
        associatedData = "",
        plaintext = "202122232425262728292a2b2c2d2e2f",
        sealed = "eb156d081ed6b6b55f4612f021d87b395804fd3cb2ea86690847fa5306bee003",
        isValid = false,
    ),
    // valid: SpecialCase (special case)
    WycheproofSealing(
        name = "aes_gcm tcId 176",
        algorithm = AeadAlgorithm.A192GCM,
        key = "00112233445566778899aabbccddeeff1021324354657687",
        nonce = "000000000000000000000000",
        associatedData = "",
        plaintext = "0b4dbbba8982e0f649f8ba85f3aa061b",
        sealed = "3f875c9bd7d8511448459468e398c3b2ffffffffffffffffffffffffffffffff",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_gcm tcId 178",
        algorithm = AeadAlgorithm.A192GCM,
        key = "5019eb9fef82e5750b631758f0213e3e5fcca12748b40eb4",
        nonce = "ff0ddb0a0d7b36d219da12b5",
        associatedData = "",
        plaintext = "",
        sealed = "7971284e6c9e6aac346fe2b7a0a064c2",
        isValid = true,
    ),
    // invalid: ModifiedTag (Flipped bit 0 in tag)
    WycheproofSealing(
        name = "aes_gcm tcId 213",
        algorithm = AeadAlgorithm.A192GCM,
        key = "000102030405060708090a0b0c0d0e0f1011121314151617",
        nonce = "505152535455565758595a5b",
        associatedData = "",
        plaintext = "202122232425262728292a2b2c2d2e2f",
        sealed = "458256842dfd297f30bd2f8f15c92db0b5e44c5b2fe90e4c78f358da0d99cb64",
        isValid = false,
    ),
    // valid: Ktv
    WycheproofSealing(
        name = "aes_gcm tcId 92",
        algorithm = AeadAlgorithm.A256GCM,
        key = "29d3a44f8723dc640239100c365423a312934ac80239212ac3df3421a2098123",
        nonce = "00112233445566778899aabb",
        associatedData = "aabbccddeeff",
        plaintext = "",
        sealed = "2a7d77fa526b8250cb296078926b5020",
        isValid = true,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "aes_gcm tcId 95",
        algorithm = AeadAlgorithm.A256GCM,
        key = "51e4bf2bad92b7aff1a4bc05550ba81df4b96fabf41c12c7b00e60e48db7e152",
        nonce = "4f07afedfdc3b6c2361823d3",
        associatedData = "",
        plaintext = "be3308f72a2c6aed",
        sealed = "cf332a12fdee800b602e8d7c4799d62c140c9bb834876b09",
        isValid = true,
    ),
    // valid: SpecialCase (special case)
    WycheproofSealing(
        name = "aes_gcm tcId 128",
        algorithm = AeadAlgorithm.A256GCM,
        key = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f",
        nonce = "000000000000000000000000",
        associatedData = "",
        plaintext = "561008fa07a68f5c61285cd013464eaf",
        sealed = "23293e9b07ca7d1b0cae7cc489a973b3ffffffffffffffffffffffffffffffff",
        isValid = true,
    ),
    // invalid: ModifiedTag (Flipped bit 0 in tag)
    WycheproofSealing(
        name = "aes_gcm tcId 130",
        algorithm = AeadAlgorithm.A256GCM,
        key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce = "505152535455565758595a5b",
        associatedData = "",
        plaintext = "202122232425262728292a2b2c2d2e2f",
        sealed = "b2061457c0759fc1749f174ee1ccadfa9de8fef6d8ab1bf1bf887232eab590dd",
        isValid = false,
    ),
    // invalid: ModifiedTag (msbs changed in tag)
    WycheproofSealing(
        name = "aes_gcm tcId 155",
        algorithm = AeadAlgorithm.A256GCM,
        key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce = "505152535455565758595a5b",
        associatedData = "",
        plaintext = "202122232425262728292a2b2c2d2e2f",
        sealed = "b2061457c0759fc1749f174ee1ccadfa1c687e76582b9b713f08f2b26a35105d",
        isValid = false,
    ),
    // valid: Pseudorandom
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 2",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "80ba3192c803ce965ea371d5ff073cf0f43b6a2ab576b208426e11409c09b9b0",
        nonce = "4da5bf8dfd5852c1ea12379d",
        associatedData = "",
        plaintext = "",
        sealed = "76acb342cf3166a5b63c0c0ea1383c8d",
        isValid = true,
    ),
    // valid: EdgeCaseCiphertext
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 122",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        nonce = "000102030405060708090a0b",
        associatedData = "00000000000000000000000000000000",
        plaintext = "65b63bf074b7283992e24b1ac0df0d22b555dbe2254d94a43f1de748d3cc6f0d",
        sealed = "000000000000000000000000000000000000000000000000000000000000000039f4fce3026d83789ffd1ee6f2cd7c4f",
        isValid = true,
    ),
    // invalid: ModifiedTag (Flipped bit 0 in tag expected tag:f4409bb729039d0814ac514054323f44)
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 146",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        nonce = "000102030405060708090a0b",
        associatedData = "000102",
        plaintext = "",
        sealed = "f5409bb729039d0814ac514054323f44",
        isValid = false,
    ),
    // invalid: ModifiedTag (Tag changed to all zero expected tag:66405a16e8b44eba92aa47f5cea52b7a)
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 204",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        nonce = "000102030405060708090a0b",
        associatedData = "000102",
        plaintext = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        sealed = """
            d03bcb3ca52d48d1d203b1e7b1a5995af1a0466a61bb386a2e12d189a2c4ea15e9000000000000000000000000000000
            00
        """,
        isValid = false,
    ),
    // valid: EdgeCasePolyKey (edge case for poly1305 key:ffffffefeb344f6bc37ba77ea2ee06dfe8c7f4ae10810422124fc5e1bd7fe301)
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 206",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce = "000102030405060710abb165",
        associatedData = """
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffffffffffffffffffff
        """,
        plaintext = """
            dc8ce708bf26aab862d97e1b42f31ef38c382cf07174142ea564920612997b1c2e38aca2438b588d5459493e97e7fa33
            0ff9bc3b9458297ba0967d86ed090b435103478f2869b93ee29c837e95fb6b9903f3b735b7345428eb93b3db1d9b5187
            cebb889aa177d83e4f63fc9a5c0596eed939883d06aacdfdea44fdecdf5cb7fc
        """,
        sealed = """
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc296436246c3a7c4b3ba09ab2a6a0889
        """,
        isValid = true,
    ),
    // valid: EdgeCasePolyKey (edge case for poly1305 key:01517a2ceb89bbfb5741f7d9000000401a65b132ad661072a00ffe7defbb18a5)
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 224",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "9de836aa579585081f330a7c4036e20e38ef15eff3945184d231867f505fffdf",
        nonce = "000000001011121308cb0f3f",
        associatedData = """
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffffffffffffffffffff
        """,
        plaintext = """
            c7d843188ab193dfef5c4daf583f952cd4b195f240fa2e704d021723023c123371a41e87dfc6e6c3874a42f331cf0359
            88a38c72ba2da854b1208f98bf8cc29948169481ab3a402d5fcc7ff78f9e31925576dc3938074b8c5b27960e3afc750a
            d686563688b7441787288d5256c1301d563b7744843bd1ab4eff5be6f1653d
        """,
        sealed = """
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff2045815b8211b9a2995effe0b8ed9868
        """,
        isValid = true,
    ),
    // valid: EdgeCaseTag (edge case for tag)
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 226",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        nonce = "000102030405060708090a0b",
        associatedData = "ffffffffffffffffffffffffffffffff415771fda4fbcc55c377f73203e60226",
        plaintext = """
            e48caf8a76183327c9561a4651c07c822ccd1642c06607d0d4bc0afb4de15915dbfa3b0b422e77e15c64bf6247031f15
            fdb643117809821870000adf83834da5
        """,
        sealed = """
            ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffffffffffffffffffff000102030405060708090a0b0c0d0e0f
        """,
        isValid = true,
    ),
    // valid: EdgeCasePoly1305 (Intermediate sum of poly1305 after processing112 bytes is 0x0.)
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 233",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce = "000102030405060710abb165",
        associatedData = "ffffffff",
        plaintext = """
            c68ce708bf26aab862d97e1b42f31ef37bb66f8090c149e452ec7f20327eb2ea2e38aca2438b588d5459493e97e7fa33
            0ff9bc23c897df6b00af86931d6c81555103478f2869b93ee29c837e95fb6b9903f3b72debfba2384baa48ceedfedb91
        """,
        sealed = """
            e5ffffffffffffffffffffffffffffff0871bc8f1e4aa235087712d9df183609ffffffffffffffffffffffffffffffff
            ffffffe7a33009ef5fc604ea0f9a75e9ffffffffffffffffffffffffffffffffffffffe7a33009ef5fc604ea0f9a75e9
            3572162777262c518eef573b720e8e64
        """,
        isValid = true,
    ),
    // valid: EdgeCasePoly1305 (Intermediate sum of poly1305 after processing80 bytes is 0x100000000000000000000000000000001.)
    WycheproofSealing(
        name = "chacha20_poly1305 tcId 315",
        algorithm = AeadAlgorithm.CHACHA20_POLY1305,
        key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce = "000102030405060703e76f6f",
        associatedData = "ffffffff",
        plaintext = """
            3dde9b9ec8b247d42bbee2016d6715bac5629699cfd4d9036cef478ed705be5650f575882c3800f757ea6e0f8c6d47ac
            c6e551e0be2fd7029fa1341352da1ac3
        """,
        sealed = """
            ddffffffffffffffffffffffffffffff7817ec25241bcc26c5b27dadbcb12b0f61fa3a21712933597b1da91633f3e647
            61fa3a21712933597b1da91633f3e647f8800c5b6283dddfc41f935c01bd0d24
        """,
        isValid = true,
    ),
)

/** ECDH, X25519 and X448, with points off the curve and of low order. */
internal val WYCHEPROOF_AGREEMENTS: List<WycheproofAgreement> = listOf(
    // valid: Normal (normal case)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 1",
        type = KeyType.P256,
        privateKey = "0612465c89a023ab17855b0a6bcebfd3febb53aef84138647b5352e02c10c346",
        publicKey = """
            04b59cc7671dd6a6b836e2cd9396ef5618b2ff3e8192dd7c9d36c27cb56ff916614826d9dbd5ae64cdd8575068bbc9e6
            3f231ea57ed03248844c09331b95392053
        """,
        peerPublicKey = """
            0462d5bd3372af75fe85a040715d0f502428e07046868b0bfdfa61d731afe44f26ac333a93a9e70a81cd5a95b5bf8d13
            990eb741c8c38872b4a07d275a014e30cf
        """,
        sharedSecret = "53020d908b0219328b658b525f26780e3ae12bcd952bb25a93bc0895e1714285",
    ),
    // valid: EdgeCaseSharedSecret (shared secret has x-coordinate that satisfies x**2 = 0)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 3",
        type = KeyType.P256,
        privateKey = "0a0d622a47e48f6bc1038ace438c6f528aa00ad2bd1da5f13ee46bf5f633d71a",
        publicKey = """
            0474618cbaaf69ff590f5fb58551ce4a948b5c7251d40e595a18b1ba6bbee6ada5bff403a8e99d53a70d3ce4610bfd05
            d4ba3a8855b6a0d363c81f7d078cdecd92
        """,
        peerPublicKey = """
            0458fd4168a87795603e2b04390285bdca6e57de6027fe211dd9d25e2212d29e62080d36bd224d7405509295eed02a17
            150e03b314f96da37445b0d1d29377d12c
        """,
        sharedSecret = "0000000000000000000000000000000000000000000000000000000000000000",
    ),
    // valid: EdgeCaseSharedSecret (shared secret has x-coordinate p-3)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 4",
        type = KeyType.P256,
        privateKey = "0a0d622a47e48f6bc1038ace438c6f528aa00ad2bd1da5f13ee46bf5f633d71a",
        publicKey = """
            0474618cbaaf69ff590f5fb58551ce4a948b5c7251d40e595a18b1ba6bbee6ada5bff403a8e99d53a70d3ce4610bfd05
            d4ba3a8855b6a0d363c81f7d078cdecd92
        """,
        peerPublicKey = """
            04a1ecc24bf0d0053d23f5fd80ddf1735a1925039dc1176c581a7e795163c8b9ba2cb5a4e4d5109f4527575e3137b83d
            79a9bcb3faeff90d2aca2bed71bb523e7e
        """,
        sharedSecret = "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
    ),
    // valid: EdgeCaseEphemeralKey (y-coordinate of the public key is small)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 48",
        type = KeyType.P256,
        privateKey = "55d55f11bb8da1ea318bca7266f0376662441ea87270aa2077f1b770c4854a48",
        publicKey = """
            044b1663ee1d9330b72b20beb283985099eff7b407a5e977a45a825de29dee96e9e9d074ae4a800e5c767e99eb88cd1d
            57b0578a620ed2beb557a84f3f76201a75
        """,
        peerPublicKey = """
            047fffffffffffffffffffffffeecf2230ffffffffffffffffffffffffffffffff00000001c7c30643abed0af0a49fe3
            52cb483ff9b97dccdf427c658e8793240d
        """,
        sharedSecret = "6fd26661851a8de3c6d06f834ef3acb8f2a5f9c136a985ffe10d5eeb51edcfa3",
    ),
    // valid: EdgeCaseEphemeralKey (y-coordinate of the public key is large)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 54",
        type = KeyType.P256,
        privateKey = "55d55f11bb8da1ea318bca7266f0376662441ea87270aa2077f1b770c4854a48",
        publicKey = """
            044b1663ee1d9330b72b20beb283985099eff7b407a5e977a45a825de29dee96e9e9d074ae4a800e5c767e99eb88cd1d
            57b0578a620ed2beb557a84f3f76201a75
        """,
        peerPublicKey = """
            047fffffffffffffffffffffffeecf2230fffffffffffffffffffffffffffffffffffffffd383cf9bd5412f50f5b601c
            ad34b7c00746823320bd839a71786cdbf2
        """,
        sharedSecret = "6fd26661851a8de3c6d06f834ef3acb8f2a5f9c136a985ffe10d5eeb51edcfa3",
    ),
    // valid: EdgeCaseDoubling (edge case for computation of x with projective coordinates)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 111",
        type = KeyType.P256,
        privateKey = "e461c5b5e63d75b4c8c123bf8b9cd45e712af08f7e2e494a8f255ac9d80e058b",
        publicKey = """
            04b0c832a324e80ad028f72ff9bd8f5f0d1aad5c121dc4cbeb77de40d8a70f4a859278721b238499bfb0c9785d6f2dca
            2bc9f63651a458b55510a22754be3de203
        """,
        peerPublicKey = """
            04851eb1b8699d1cc01c6b6048139797dab3981c924f9ef81bd1f464c3182c870901285b2ae7cbcabfd5bccb9441eb33
            76b491595f60a1ec21dbe9f972bc32abbe
        """,
        sharedSecret = "6d03fef6b354840f4642fba1c8fce9f7d1cda8ae27b6ca01510fb44573fdaffb",
    ),
    // valid: AdditionChain (edge case private key)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 315",
        type = KeyType.P256,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000003",
        publicKey = """
            045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c8734640c4998ff7e374b06ce1a64a2
            ecd82ab036384fb83d9a79b127a27d5032
        """,
        peerPublicKey = """
            0431028f3377fc8f2b1967edaab90213acad0da9f50897f08f57537f78f116744743a1930189363bbde2ac4cbd1649cd
            c6f451add71dd2f16a8a867f2b17caa16b
        """,
        sharedSecret = "85a0b58519b28e70a694ec5198f72c4bfdabaa30a70f7143b5b1cd7536f716ca",
    ),
    // valid: CVE-2017-8932 (CVE-2017-8932)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 330",
        type = KeyType.P256,
        privateKey = "2a265f8bcbdcaf94d58519141e578124cb40d64a501fba9c11847b28965bc737",
        publicKey = """
            041c007ceecf215608677a287f8e70ba6ed5c0465844bd88c9e35171312f3468a60e0bb19e533eb4c1162bdaafcb0534
            83b1c0759f8ce0360fc3c88cd07d50eab9
        """,
        peerPublicKey = """
            04023819813ac969847059028ea88a1f30dfbcde03fc791d3a252c6b41211882eaf93e4ae433cc12cf2a43fc0ef26400
            c0e125508224cdb649380f25479148a4ad
        """,
        sharedSecret = "4d4de80f1534850d261075997e3049321a0864082d24a917863366c0724f5ae3",
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 332",
        type = KeyType.P256,
        privateKey = "7e4aa54f714bf01df85c50269bea3a86721f84afe74f7b41ea58abcf3474e88d",
        publicKey = """
            0447f67de35e5cb432b057e8a0d0ff622eb698b34bc9ffe52351193663cc6e7274140f815ef61ff6ed06df0a150366ea
            bcfb18eda1cee3d4b30f2d15d4a4fae517
        """,
        peerPublicKey = """
            040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            0000000000000000000000000000000000
        """,
        sharedSecret = null,
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 336",
        type = KeyType.P256,
        privateKey = "7e4aa54f714bf01df85c50269bea3a86721f84afe74f7b41ea58abcf3474e88d",
        publicKey = """
            0447f67de35e5cb432b057e8a0d0ff622eb698b34bc9ffe52351193663cc6e7274140f815ef61ff6ed06df0a150366ea
            bcfb18eda1cee3d4b30f2d15d4a4fae517
        """,
        peerPublicKey = """
            040000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000
            0000000000000000000000000000000000
        """,
        sharedSecret = null,
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 340",
        type = KeyType.P256,
        privateKey = "7e4aa54f714bf01df85c50269bea3a86721f84afe74f7b41ea58abcf3474e88d",
        publicKey = """
            0447f67de35e5cb432b057e8a0d0ff622eb698b34bc9ffe52351193663cc6e7274140f815ef61ff6ed06df0a150366ea
            bcfb18eda1cee3d4b30f2d15d4a4fae517
        """,
        peerPublicKey = """
            04ffffffff00000001000000000000000000000000fffffffffffffffffffffffe000000000000000000000000000000
            0000000000000000000000000000000000
        """,
        sharedSecret = null,
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp256r1_ecpoint tcId 347",
        type = KeyType.P256,
        privateKey = "7e4aa54f714bf01df85c50269bea3a86721f84afe74f7b41ea58abcf3474e88d",
        publicKey = """
            0447f67de35e5cb432b057e8a0d0ff622eb698b34bc9ffe52351193663cc6e7274140f815ef61ff6ed06df0a150366ea
            bcfb18eda1cee3d4b30f2d15d4a4fae517
        """,
        peerPublicKey = """
            04ffffffff00000001000000000000000000000000ffffffffffffffffffffffffffffffff0000000100000000000000
            0000000000ffffffffffffffffffffffff
        """,
        sharedSecret = null,
    ),
    // valid: Normal (normal case)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 1",
        type = KeyType.P384,
        privateKey = "766e61425b2da9f846c09fc3564b93a6f8603b7392c785165bf20da948c49fd1fb1dee4edd64356b9f21c588b75dfd81",
        publicKey = """
            047a6ec8d311d5ca588baed41be3e98f30c9294844ecbb629995653635dbc22da2f083f29711e0f9c5963bc021bd8cb2
            109daf56a55f883a7200cea9c4de44488e6dc49fb9c394f51cb5a49fc69d7e8a034792963ae4eabc63483a2cf1a899e8
            c8
        """,
        peerPublicKey = """
            04790a6e059ef9a5940163183d4a7809135d29791643fc43a2f17ee8bf677ab84f791b64a6be15969ffa012dd9185d87
            96d9b954baa8a75e82df711b3b56eadff6b0f668c3b26b4b1aeb308a1fcc1c680d329a6705025f1c98a0b5e5bfcb163c
            aa
        """,
        sharedSecret = "6461defb95d996b24296f5a1832b34db05ed031114fbe7d98d098f93859866e4de1e229da71fef0c77fe49b249190135",
    ),
    // valid: EdgeCaseSharedSecret (shared secret has x-coordinate that satisfies x**2 = 0)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 3",
        type = KeyType.P384,
        privateKey = "a2b6442a37f8a3759d2cb91df5eca75b14f5a6766da8035cc1943b15a8e4ebb6025f373be334080f22ab821a3535a6a7",
        publicKey = """
            045fb6fc5f17d587dee5e9502c4c488ef3d6b06c098102f6230a264d0b4d1927c461601e47cab6d93faf0ee98229d5c5
            ddb416c8a521fdefccab5cbd14a39b05c6b88cb65ffb487908625235c69164c39e5e27ec347c7f58f8311ade42034a8c
            e1
        """,
        peerPublicKey = """
            04490e96d17f4c6ceccd45def408cea33e9704a5f1b01a3de2eaaa3409fd160d78d395d6b3b003d71fd1f590fad95bf1
            c9d8665efc2070d059aa847125c2f707435955535c7c5df6d6c079ec806dce6b6849d337140db7ca50616f9456de1323
            c4
        """,
        sharedSecret = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    // valid: EdgeCaseSharedSecret (shared secret has x-coordinate p-1)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 6",
        type = KeyType.P384,
        privateKey = "a2b6442a37f8a3759d2cb91df5eca75b14f5a6766da8035cc1943b15a8e4ebb6025f373be334080f22ab821a3535a6a7",
        publicKey = """
            045fb6fc5f17d587dee5e9502c4c488ef3d6b06c098102f6230a264d0b4d1927c461601e47cab6d93faf0ee98229d5c5
            ddb416c8a521fdefccab5cbd14a39b05c6b88cb65ffb487908625235c69164c39e5e27ec347c7f58f8311ade42034a8c
            e1
        """,
        peerPublicKey = """
            04d69850ccbacc4736ea200ff2f8488f26247945a2ab48dd3708f494b293d8cba83417f48974881c7fb03854089bbf66
            cc1c773ec03cb8cd5f007ec3b03bdd05a409b352103f0decf25b41673ab8ca3d04334babee01219f15701f2bca22d40b
            37
        """,
        sharedSecret = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffe",
    ),
    // valid: EdgeCaseEphemeralKey (y-coordinate of the public key has many trailing 0's)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 46",
        type = KeyType.P384,
        privateKey = "2bc15cf3981eab6102c39f9a925aa1309db59c2c02a54411928d73c3945d157848dc36959efef7495c8528ea284c1c97",
        publicKey = """
            04cb52a5b37636b4210073425274422b0ad6dada3937c94612a48cb2892dfbc06c32addbbe9dea142f09c3ba5e58f154
            ee208a84e0c73a062087b49c2d136b32ceab49ad9ddcfae9244029c4120cbb9ff6087f2ebe5688c20797a647c871d0d1
            04
        """,
        peerPublicKey = """
            04000000000000000000000000000000000000000000000000000000001f03123b000000000000000000000000000000
            0071bd1e700c34075c3cade8ce29d33724af68a7672b265a4e157055360440ab7c461b8e9ac8024e63a8b9c17c000000
            00
        """,
        sharedSecret = "ea817dff44f1944a38444498f1b6c1a70a8b913aa326bc2acc5068805d8ddd7a5e41b8ee5b8371a1cf3f7a094258e3a6",
    ),
    // valid: EdgeCaseDoubling (edge case for Jacobian and projective coordinates)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 95",
        type = KeyType.P384,
        privateKey = "938f3dbe37135cd8c8c04182952f6e6f9bfe7a4cff4eacf90612a48865dc43e9b5d230f761d1fc4dfb69be20e84ccc8f",
        publicKey = """
            048a9c5227d1390259b6750959af6ef9bc0a51b0f085c99933f56a763a60b590f7115f0c6cf1e30d355ebbe7601ecb4d
            1abbd2df65ae399a71780de11e3cf8f1aa32952fc4b1488284452f43a90b9dd1f31a3aaca719114fe70537f9c6dec079
            51
        """,
        peerPublicKey = """
            0487221e1bb91d5b6f6852b8026b4f07fa3feed095f9173896854132a1ef7740205f57a5a8f157ea59837b27677e465b
            c86385be41e0220ccb27e61d1539ac35c0230c1a7085fa1b35a4fccbee2f31c91ec56ad0e20d718c66e2329e09f96f2c
            eb
        """,
        sharedSecret = "f722b9e9bc9ae1658fe88be2b585cc97ca6e3ceb0be0b7cf6a948726686d9182045fa7291cb185164f8e777649242dc4",
    ),
    // valid: AdditionChain (edge case private key)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 760",
        type = KeyType.P384,
        privateKey = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
        publicKey = """
            04077a41d4606ffa1464793c7e5fdc7d98cb9d3910202dcd06bea4f240d3566da6b408bbae5026580d02d7e5c70500c8
            31c995f7ca0b0c42837d0bbe9602a9fc998520b41c85115aa5f7684c0edc111eacc24abd6be4b5d298b65f28600a2f1d
            f1
        """,
        peerPublicKey = """
            04e9dfaaab808b3aac1ccca7cc6242a7ee583249afe8ee8f66b904cc8eec34ad334456e00f33a94de8b5169cf0199550
            c020156e9651734ff999c5f3ea62b83d0083a6093f234457251ecf72c41e4df7cea2420b5454a7f690034380bac981e9
            2e
        """,
        sharedSecret = "455aea9924330bd6d2d6403478327900e172e93598e254cf6d8eb13f0a3d21be51a46107333844e61dfa3d80df6928e9",
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 773",
        type = KeyType.P384,
        privateKey = "c6cafb74e2a50c82c7a63d13294bfea13d0bc504ba2b08a392c9081bf3815d9e44d969ed7f05ffd1d8594355053c6147",
        publicKey = """
            045e53e836146b51967e75c62347b4146e79c05610ac618b95d9a6142c0b23fbcd3e3af8654ada3bbfe81e80a757ac16
            23dad5c2793a8bde3e8a47abdba3257e41c70747c8967bb594e0af5d3b97fa11e82f71f229cf4cff3b5cc85b5da8090e
            70
        """,
        peerPublicKey = """
            040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            00
        """,
        sharedSecret = null,
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 777",
        type = KeyType.P384,
        privateKey = "c6cafb74e2a50c82c7a63d13294bfea13d0bc504ba2b08a392c9081bf3815d9e44d969ed7f05ffd1d8594355053c6147",
        publicKey = """
            045e53e836146b51967e75c62347b4146e79c05610ac618b95d9a6142c0b23fbcd3e3af8654ada3bbfe81e80a757ac16
            23dad5c2793a8bde3e8a47abdba3257e41c70747c8967bb594e0af5d3b97fa11e82f71f229cf4cff3b5cc85b5da8090e
            70
        """,
        peerPublicKey = """
            040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            00
        """,
        sharedSecret = null,
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 781",
        type = KeyType.P384,
        privateKey = "c6cafb74e2a50c82c7a63d13294bfea13d0bc504ba2b08a392c9081bf3815d9e44d969ed7f05ffd1d8594355053c6147",
        publicKey = """
            045e53e836146b51967e75c62347b4146e79c05610ac618b95d9a6142c0b23fbcd3e3af8654ada3bbfe81e80a757ac16
            23dad5c2793a8bde3e8a47abdba3257e41c70747c8967bb594e0af5d3b97fa11e82f71f229cf4cff3b5cc85b5da8090e
            70
        """,
        peerPublicKey = """
            04fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffff
            fe0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            00
        """,
        sharedSecret = null,
    ),
    // invalid: InvalidCurveAttack (point is not on curve)
    WycheproofAgreement(
        name = "ecdh_secp384r1_ecpoint tcId 788",
        type = KeyType.P384,
        privateKey = "c6cafb74e2a50c82c7a63d13294bfea13d0bc504ba2b08a392c9081bf3815d9e44d969ed7f05ffd1d8594355053c6147",
        publicKey = """
            045e53e836146b51967e75c62347b4146e79c05610ac618b95d9a6142c0b23fbcd3e3af8654ada3bbfe81e80a757ac16
            23dad5c2793a8bde3e8a47abdba3257e41c70747c8967bb594e0af5d3b97fa11e82f71f229cf4cff3b5cc85b5da8090e
            70
        """,
        peerPublicKey = """
            04fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffff
            fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffff
            ff
        """,
        sharedSecret = null,
    ),
    // valid: Normal (normal case)
    WycheproofAgreement(
        name = "x25519 tcId 1",
        type = KeyType.X25519,
        privateKey = "c8a9d5a91091ad851c668b0736c1c9a02936c0d3ad62670858088047ba057475",
        publicKey = "5f64b41cce8a6b3d6a38763088f615a4977d422288ae42b49ab3a57e2fcd6f6d",
        peerPublicKey = "504a36999f489cd2fdbc08baff3d88fa00569ba986cba22548ffde80f9806829",
        sharedSecret = "436a2c040cf45fea9b29a0cb81b1f41458f863d0d61b453d0a982720d6d61320",
    ),
    // acceptable: Twist (public key on twist)
    WycheproofAgreement(
        name = "x25519 tcId 2",
        type = KeyType.X25519,
        privateKey = "d85d8c061a50804ac488ad774ac716c3f5ba714b2712e048491379a500211958",
        publicKey = "a9031f9b6da27e020e57e20429f2e2b5b8348c49282106c2a5b2365a723f0d20",
        peerPublicKey = "63aa40c6e38346c5caf23a6df0a5e6c80889a08647e551b3563449befcfc9733",
        sharedSecret = "279df67a7c4611db4708a0e8282b195e5ac0ed6f4b2f292c6fbd0acac30d1332",
    ),
    // valid: SpecialPublicKey (edge case public key)
    WycheproofAgreement(
        name = "x25519 tcId 34",
        type = KeyType.X25519,
        privateKey = "a8386f7f16c50731d64f82e6a170b142a4e34f31fd7768fcb8902925e7d1e25a",
        publicKey = "5f9cb83224385a99f8c1f05851dc383256d3ef552f5c87c5993ee8a46ca86471",
        peerPublicKey = "0400000000000000000000000000000000000000000000000000000000000000",
        sharedSecret = "34b7e4fa53264420d9f943d15513902342b386b172a0b0b7c8b8f2dd3d669f59",
    ),
    // acceptable: NonCanonicalPublic, Twist, SpecialPublicKey (non-canonical public key)
    WycheproofAgreement(
        name = "x25519 tcId 87",
        type = KeyType.X25519,
        privateKey = "0016b62af5cabde8c40938ebf2108e05d27fa0533ed85d70015ad4ad39762d54",
        publicKey = "7a4e1410317b3db3ebaaa3230906c8a26b3ea05a5f392c1c3badeac560a49c4e",
        peerPublicKey = "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        sharedSecret = "b4d10e832714972f96bd3382e4d082a21a8333a16315b3ffb536061d2482360d",
    ),
    // acceptable: EdgeCaseShared, Twist (edge case for shared secret)
    WycheproofAgreement(
        name = "x25519 tcId 103",
        type = KeyType.X25519,
        privateKey = "60a3a4f130b98a5be4b1cedb7cb85584a3520e142d474dc9ccb909a073a9767f",
        publicKey = "7c6ccba92ff00a6e83382cd06b9ec9e6581eafe3c243f0c52cf68e067843e37a",
        peerPublicKey = "b7b6d39c765cb60c0c8542f4f3952ffb51d3002d4aeb9f8ff988b192043e6d0a",
        sharedSecret = "0200000000000000000000000000000000000000000000000000000000000000",
    ),
    // valid: EdgeCasePrivateKey (private key == -1 (mod order))
    WycheproofAgreement(
        name = "x25519 tcId 511",
        type = KeyType.X25519,
        privateKey = "a023cdd083ef5bb82f10d62e59e15a6800000000000000000000000000000050",
        publicKey = "0900000000000000000000000000000000000000000000000000000000000000",
        peerPublicKey = "6c05871352a451dbe182ed5e6ba554f2034456ffe041a054ff9cc56b8e946376",
        sharedSecret = "6c05871352a451dbe182ed5e6ba554f2034456ffe041a054ff9cc56b8e946376",
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 69",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "0000000000000000000000000000000000000000000000000000000000000000",
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 70",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "0100000000000000000000000000000000000000000000000000000000000000",
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret, Twist (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 71",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 72",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 73",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 74",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 75",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x25519 tcId 76",
        type = KeyType.X25519,
        privateKey = "786a33a4f7af297a20e7642925932bf509e7070fa1bc36986af1eb13f4f50b55",
        publicKey = "37e753e443720249fd1a070741f6bb86aeddf41fddb87554f7e1e792ee145803",
        peerPublicKey = "0000000000000000000000000000000000000000000000000000000000000080",
        sharedSecret = null,
    ),
    // valid: Normal (normal case)
    WycheproofAgreement(
        name = "x448 tcId 1",
        type = KeyType.X448,
        privateKey = """
            e41c63d5159c89de12163fde9d04cf1f430f346b8b2c1f2a4b1f5aee63d17aec29d4b1debf8b6457e7809d2b15ff9779
            c97becb04b824efa
        """,
        publicKey = """
            9fcade44a73abbeabbe69ec739aebcd1e8153531aba23461ca5bead615256a764f5fe0e7701a4f186cf0b2844c0bb229
            96ae67325ae35e28
        """,
        peerPublicKey = """
            f8073fc01c8358362c08740c914b419847ef1e409f4e40d9440febc26f00551adb1c37c6c2a87d8283b8cb453e928a0d
            42793f72894e0f81
        """,
        sharedSecret = """
            acd496ceb5f68bf9c267196b405f59701a40ec88744b7e5e60bf8f81e8b13df448efe402001750edb0b695a0512f08c5
            72a2e356493d170b
        """,
    ),
    // acceptable: Twist (public key on twist)
    WycheproofAgreement(
        name = "x448 tcId 2",
        type = KeyType.X448,
        privateKey = """
            fcb4ed3afa64c84b7844965c848ad88819241911cd65d35a2bc26a073c08d8e191bcfa04b2dbd94e219f746df929d329
            8e03afeb73b4fbdb
        """,
        publicKey = """
            d44d84426d7cc4632b711b379a637d747dc1e29d319e833a2e345a0f23bbb8ce765ddbb1d961d17dbb419a1d57b53200
            96b93db13855b7b0
        """,
        peerPublicKey = """
            f8d9144304bd8c4d1fa68957026fc5c1b75020365b0991d2eb1541a4dfa3f15e7a70285cd3828b529bece021d3e03a41
            5e4f8c02eb89ef19
        """,
        sharedSecret = """
            3f97c3f87b967daac4e5d12eae05a80c751c3b3e1070886b083e90bb8f63cf76aea0cd4bf5032187e52b1d0513c96f1a
            c830debcd37887ab
        """,
    ),
    // acceptable: NonCanonicalPublic, SpecialPublicKey (non-canonical public key)
    WycheproofAgreement(
        name = "x448 tcId 72",
        type = KeyType.X448,
        privateKey = """
            640b7820d3c9bc49d685fb8074fe9842522f9c5ad334da17a647c6bdae72454ccd25ca3372b610ebf89c0a336b4fd59a
            82f6875f37dc86e4
        """,
        publicKey = """
            a4fabbfa2325cc8283528e1abb5490b8fb887e80c328056b9a8a18abca632da875a4b70ec4d61c02499c6001b2d7f534
            b9b6408a637f3f18
        """,
        peerPublicKey = """
            01000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffff
        """,
        sharedSecret = """
            486806126fa8fd7b255915560d4d54ada9acc05b1b5464cf7b5f11671ff0076b2a3888652855c2818bc28ba3c7b344cb
            1006143bfe1a971e
        """,
    ),
    // acceptable: EdgeCaseShared, Twist (edge case for shared secret)
    WycheproofAgreement(
        name = "x448 tcId 91",
        type = KeyType.X448,
        privateKey = """
            70ef97865bee47cf00de84606408e2701ad8bf6ed311039764a3a4f130b98a5be4b1cedb7cb85584a3520e142d474dc9
            ccb909a073a976bf
        """,
        publicKey = """
            9844a639bc5157eeb71a4614c1fb5f6739789501d6fea2493ea650da9b4704e0c19ebe28e8ae04856ddcdc7aa6376276
            293edc4029fce1c1
        """,
        peerPublicKey = """
            c551027288f77364659079b5db7368b4cf8fd6f1d70dc1f145a33e85d371e07a3afead484a0eadf0ba5d043bc27ea195
            f2005310beea24a0
        """,
        sharedSecret = """
            f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
            ffffffffffffff7f
        """,
    ),
    // valid: EdgeCasePrivateKey (private key == -1 (mod order))
    WycheproofAgreement(
        name = "x448 tcId 503",
        type = KeyType.X448,
        privateKey = """
            be58b958ddcc5bb1a9ccdbc43ccc1fa7d0102f6a70488ad590b3f26ffdffffffffffffffffffffffffffffffffffffff
            ffffffffffffff3f
        """,
        publicKey = """
            7c5aedf3947eb4c58d80969a81e4172eb9198da52c514a8b8887e2ac73dee38bf36cff192e447200c2a80667b3d89aca
            3a3846912b244a82
        """,
        peerPublicKey = """
            a71742c472d8eee636a974dd98f554ad2f89911f80abdb3d8fa03bbb981917b19d925581bcce7193c8839f6b2e0ff6c1
            da7c202970b3da46
        """,
        sharedSecret = """
            caba0271ea05eabf9d92314311cedf54df44739623a60004dd62d5ccac1f4302644b2f0b75e35b11a1831a87548238b9
            c36e71e5f7c57d10
        """,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x448 tcId 64",
        type = KeyType.X448,
        privateKey = """
            c05bd19c61d1c2c0e79414345cfb9c138eed88054fac8f74b2c4b5e1e817aaad629d159903bef40c10c85a8b90b8433c
            7f35248d72bea2d1
        """,
        publicKey = """
            8136df8fd4e9c5cb033f135e46943bcc7334580ab4d6b5f722d82a2c351d1eaae82dfffd193be5938faa40747cb4ab19
            704361623276def2
        """,
        peerPublicKey = """
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            0000000000000000
        """,
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret, Twist (public key with low order)
    WycheproofAgreement(
        name = "x448 tcId 65",
        type = KeyType.X448,
        privateKey = """
            c05bd19c61d1c2c0e79414345cfb9c138eed88054fac8f74b2c4b5e1e817aaad629d159903bef40c10c85a8b90b8433c
            7f35248d72bea2d1
        """,
        publicKey = """
            8136df8fd4e9c5cb033f135e46943bcc7334580ab4d6b5f722d82a2c351d1eaae82dfffd193be5938faa40747cb4ab19
            704361623276def2
        """,
        peerPublicKey = """
            010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            0000000000000000
        """,
        sharedSecret = null,
    ),
    // acceptable: LowOrderPublic, ZeroSharedSecret (public key with low order)
    WycheproofAgreement(
        name = "x448 tcId 66",
        type = KeyType.X448,
        privateKey = """
            c05bd19c61d1c2c0e79414345cfb9c138eed88054fac8f74b2c4b5e1e817aaad629d159903bef40c10c85a8b90b8433c
            7f35248d72bea2d1
        """,
        publicKey = """
            8136df8fd4e9c5cb033f135e46943bcc7334580ab4d6b5f722d82a2c351d1eaae82dfffd193be5938faa40747cb4ab19
            704361623276def2
        """,
        peerPublicKey = """
            fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffff
            ffffffffffffffff
        """,
        sharedSecret = null,
    ),
    // acceptable: SmallPublicKey, LowOrderPublic, SpecialPublicKey, ZeroSharedSecret (public key == 0)
    WycheproofAgreement(
        name = "x448 tcId 70",
        type = KeyType.X448,
        privateKey = """
            b8a9b9f6f1af4f1525a53b895c3bf64f23161f670fcff2fba79b8fdac07395ee99bf46278f3e948a556707cd2a889bae
            69449496295cc5a2
        """,
        publicKey = """
            a8b544f211499e4a523036595737b68e7642c342c45072b2c39ad64219329986a7e44b405ed84ff9e3304079831bf37b
            66a767e2d32b1409
        """,
        peerPublicKey = """
            fffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffff
            ffffffffffffffff
        """,
        sharedSecret = null,
    ),
    // acceptable: SmallPublicKey, LowOrderPublic, NonCanonicalPublic, Twist, SpecialPublicKey, ZeroSharedSecret (public key == 1)
    WycheproofAgreement(
        name = "x448 tcId 71",
        type = KeyType.X448,
        privateKey = """
            e0b32cd5d602cb78e54c87fe29eb6075884463334b251de203f4c46cb68ac2478391f0a3f19ccde5f8ec640cc7b58877
            b43e5b8b578b40d7
        """,
        publicKey = """
            b77467d3a89840c8e5f2de5f894401410322ce5430fe19532b750cc3889f8db2849dfe28bc5d9277bd2472d5faff9fd2
            1353cc93a6555b7b
        """,
        peerPublicKey = """
            00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffff
            ffffffffffffffff
        """,
        sharedSecret = null,
    ),
)

/** ES256, ES384 and Ed25519. */
internal val WYCHEPROOF_SIGNATURES: List<WycheproofSignature> = listOf(
    // valid: ValidSignature (signature malleability)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 1",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4
            606766b3d9685001558d1a974e7341513e
        """,
        message = "313233343030",
        signature = """
            2ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e184cd60b855d442f5b3c7b11eb6c4e0ae7
            525fe710fab9aa7c77a67f79e6fadd76
        """,
        isValid = true,
    ),
    // valid: EdgeCaseShamirMultiplication (Edge case for Shamir multiplication)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 60",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4
            606766b3d9685001558d1a974e7341513e
        """,
        message = "3639383139",
        signature = """
            64a1aab5000d0e804f3e2fc02bdee9be8ff312334e2ba16d11547c97711c898e6af015971cc30be6d1a206d4e013e099
            7772a2f91d73286ffd683b9bb2cf4f1b
        """,
        isValid = true,
    ),
    // valid: SpecialCaseHash (special case hash)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 61",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4
            606766b3d9685001558d1a974e7341513e
        """,
        message = "343236343739373234",
        signature = """
            16aea964a2f6506d6f78c81c91fc7e8bded7d397738448de1e19a0ec580bf266252cd762130c6667cfe8b7bc47d27d78
            391e8e80c578d1cd38c3ff033be928e9
        """,
        isValid = true,
    ),
    // valid: ArithmeticError (k*G has a large x-coordinate)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 115",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            040ad99500288d466940031d72a9f5445a4d43784640855bf0a69874d2de5fe103c5011e6ef2c42dcd50d5d3d29f99ae
            6eba2c80c9244f4c5422f0979ff0c3ba5e
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000004319055358e8617b0c46353d039cdaabffffffff00000000ffffffffffffffff
            bce6faada7179e84f3b9cac2fc63254e
        """,
        isValid = true,
    ),
    // valid: ArithmeticError (r,s are large)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 117",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            04ab05fd9d0de26b9ce6f4819652d9fc69193d0aa398f0fba8013e09c58220455419235271228c786759095d12b75af0
            692dd4103f19f6a8c32f49435a1e9b8d45
        """,
        message = "313233343030",
        signature = """
            ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254fffffffff00000000ffffffffffffffff
            bce6faada7179e84f3b9cac2fc63254e
        """,
        isValid = true,
    ),
    // valid: SmallRandS, ArithmeticError (small r and s)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 120",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            04a71af64de5126a4a4e02b7922d66ce9415ce88a4c9d25514d91082c8725ac9575d47723c8fbe580bb369fec9c2665d
            8e30a435b9932645482e7c9f11e872296b
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000
            00000000000000000000000000000001
        """,
        isValid = true,
    ),
    // valid: ModularInverse, ArithmeticError (edge case modular inverse)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 154",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            0461722eaba731c697c7a9ba4d0afdbb5713d8aa12b0eab601bb33dbaf792c5adc272cd993b2b663aba5b3a26c101182
            ff178684945e83879e71598b95fe647dfc
        """,
        message = "313233343030",
        signature = """
            555555550000000055555555555555553ef7a8e48d07df81a693439654210c7002f676969f451a8ccafa4c4f09791810
            e6d632dbd60b1d5540f3284fbe1889b0
        """,
        isValid = true,
    ),
    // valid: PointDuplication (point duplication during verification)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 204",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            045b812fd521aafa69835a849cce6fbdeb6983b442d2444fe70e134c027fc46963838a40f2a36092e9004e92d8d940cf
            5638550ce672ce8b8d4e15eba5499249e9
        """,
        message = "313233343030",
        signature = """
            6f2347cab7dd76858fe0555ac3bc99048c4aacafdfb6bcbe05ea6c42c4934569bb726660235793aa9957a61e76e00c2c
            435109cf9a15dd624d53f4301047856b
        """,
        isValid = true,
    ),
    // valid: EdgeCasePublicKey (x-coordinate of the public key has many trailing 0's)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 229",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            044f337ccfd67726a805e4f1600ae2849df3807eca117380239fbd816900000000ed9dea124cc8c396416411e988c30f
            427eb504af43a3146cd5df7ea60666d685
        """,
        message = "4d657373616765",
        signature = """
            d434e262a49eab7781e353a3565e482550dd0fd5defa013c7f29745eff3569f19b0c0a93f267fb6052fd8077be769c2b
            98953195d7bc10de844218305c6ba17a
        """,
        isValid = true,
    ),
    // invalid: RangeCheck (replaced r by r + n)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 2",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4
            606766b3d9685001558d1a974e7341513e
        """,
        message = "313233343030",
        signature = """
            012ba3a8bd6b94d5ed80a6d9d1190a436ebccc0833490686deac8635bcb9bf536900b329f479a2bbd0a5c384ee1493b1
            f5186a87139cac5df4087c134b49156847db
        """,
        isValid = false,
    ),
    // invalid: ModifiedInteger (replaced r by n - r)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 4",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4
            606766b3d9685001558d1a974e7341513e
        """,
        message = "313233343030",
        signature = """
            d45c5740946b2a147f59262ee6f5bc90bd01ed280528b62b3aed5fc93f06f739b329f479a2bbd0a5c384ee1493b1f518
            6a87139cac5df4087c134b49156847db
        """,
        isValid = false,
    ),
    // invalid: InvalidSignature (Signature with special case values r=0 and s=0)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 11",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4
            606766b3d9685001558d1a974e7341513e
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            00000000000000000000000000000000
        """,
        isValid = false,
    ),
    // invalid: InvalidSignature (Signature with special case values r=1 and s=0)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 18",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4
            606766b3d9685001558d1a974e7341513e
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000
            00000000000000000000000000000000
        """,
        isValid = false,
    ),
    // invalid: ArithmeticError (r too large)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 116",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            040ad99500288d466940031d72a9f5445a4d43784640855bf0a69874d2de5fe103c5011e6ef2c42dcd50d5d3d29f99ae
            6eba2c80c9244f4c5422f0979ff0c3ba5e
        """,
        message = "313233343030",
        signature = """
            ffffffff00000001000000000000000000000000fffffffffffffffffffffffcffffffff00000000ffffffffffffffff
            bce6faada7179e84f3b9cac2fc63254e
        """,
        isValid = false,
    ),
    // invalid: SmallRandS, ArithmeticError, SignatureSize (incorrect size of signature)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 121",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            04a71af64de5126a4a4e02b7922d66ce9415ce88a4c9d25514d91082c8725ac9575d47723c8fbe580bb369fec9c2665d
            8e30a435b9932645482e7c9f11e872296b
        """,
        message = "313233343030",
        signature = "0501",
        isValid = false,
    ),
    // invalid: PointDuplication, ArithmeticError (point at infinity during verify)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 169",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            04b533d4695dd5b8c5e07757e55e6e516f7e2c88fa0239e23f60e8ec07dd70f2871b134ee58cc583278456863f33c3a8
            5d881f7d4a39850143e29d4eaf009afe47
        """,
        message = "313233343030",
        signature = """
            7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a855555555000000005555555555555555
            3ef7a8e48d07df81a693439654210c70
        """,
        isValid = false,
    ),
    // invalid: PointDuplication (duplication bug)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 205",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            045b812fd521aafa69835a849cce6fbdeb6983b442d2444fe70e134c027fc469637c75bf0c5c9f6d17ffb16d2726bf30
            a9c7aaf31a8d317472b1ea145ab66db616
        """,
        message = "313233343030",
        signature = """
            6f2347cab7dd76858fe0555ac3bc99048c4aacafdfb6bcbe05ea6c42c4934569bb726660235793aa9957a61e76e00c2c
            435109cf9a15dd624d53f4301047856b
        """,
        isValid = false,
    ),
    // invalid: PointDuplication (public key shares x-coordinate with generator)
    WycheproofSignature(
        name = "ecdsa_secp256r1_sha256_p1363 tcId 221",
        algorithm = SignatureAlgorithm.ES256,
        publicKey = """
            046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e
            162bce33576b315ececbb6406837bf51f5
        """,
        message = "313233343030",
        signature = """
            bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023249249246db6db6ddb6db6db6db6db6d
            ad4591868595a8ee6bf5f864ff7be0c2
        """,
        isValid = false,
    ),
    // valid: ValidSignature (signature malleability)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 1",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138
            aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f01427440617
            4f
        """,
        message = "313233343030",
        signature = """
            12b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19daf2ca28e3113083ba8e4ae4cc45a0320abd3394f1c548d7
            1840da9fc1d2f8f8900cf485d5413b8c2574ee3a8d4ca03995ca30240e09513805bf6209b58ac7aa9cff54eecd82b9f1
        """,
        isValid = true,
    ),
    // valid: EdgeCaseShamirMultiplication (Edge case for Shamir multiplication)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 60",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138
            aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f01427440617
            4f
        """,
        message = "3133323237",
        signature = """
            ac042e13ab83394692019170707bc21dd3d7b8d233d11b651757085bdd5767eabbb85322984f14437335de0cdf565684
            bd770d3ee4beadbabe7ca46e8c4702783435228d46e2dd360e322fe61c86926fa49c8116ec940f72ac8c30d9beb3e12f
        """,
        isValid = true,
    ),
    // valid: SpecialCaseHash (special case hash)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 61",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138
            aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f01427440617
            4f
        """,
        message = "31373530353531383135",
        signature = """
            d3298a0193c4316b34e3833ff764a82cff4ef57b5dd79ed6237b51ff76ceab13bf92131f41030515b7e012d2ba857830
            bfc7518d2ad20ed5f58f3be79720f1866f7a23b3bd1bf913d3916819d008497a071046311d3c2fd05fc284c964a39617
        """,
        isValid = true,
    ),
    // valid: ArithmeticError (k*G has a large x-coordinate)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 147",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            044bf4e52f958427ebb5915fb8c9595551b4d3a3fdab67badd9d6c3093f425ba43630df71f42f0eb7ceaa94d9f6448a8
            5dd30331588249fd2fdc0b309ec7ed8481bc16f27800c13d7db700fc82e1b1c8545aa0c0d3b56e3bfe789fc18a916887
            c2
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000000000000000000000389cb27e0bc8d21fa7e5f24cb74f58851313e696333ad68b
            ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52970
        """,
        isValid = true,
    ),
    // valid: ArithmeticError (r,s are large)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 149",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            043623bb296b88f626d0f92656bf016f115b721277ccb4930739bfbd81f9c1e734630e0685d32e154e0b4a5c62e43851
            f6768356b4a5764c128c7b1105e3d778a89d1e01da297ede1bc4312c2583e0bbddd21613583dd09ab895c63be479f945
            76
        """,
        message = "313233343030",
        signature = """
            ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972
            ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52971
        """,
        isValid = true,
    ),
    // valid: SmallRandS, ArithmeticError (small r and s)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 152",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            04554f2fd0b700a9f4568752b673d9c0d29dc96c10fe67e38c6d6d339bfafe05f970da8c3d2164e82031307a44bd3225
            1171312b61b59113ff0bd3b8a9a4934df262aa8096f840e9d8bffa5d7491ded87b38c496f9b9e4f0ba1089f8d3ffc88a
            9f
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001
        """,
        isValid = true,
    ),
    // valid: ModularInverse, ArithmeticError (edge case modular inverse)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 182",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            045abbf618a084f67138c418a896d61af3af1826040835b73e7619846b495eba6f7eeaa2e9cc61c85f6100fedc25c167
            43b065a427bc503139529e4faa63dda553aed2696fd02c2b6ceb2d941d2c4363cf9ac7a6759d50e8b9d07fe286f17cef
            5c
        """,
        message = "313233343030",
        signature = """
            55555555555555555555555555555555555555555555555542766f2b5167b9f51d5e0490c2e58d28f9a40878eeec6326
            427f8227a67d9422557647d27945a90ae1d2ec2931f90113cd5b407099e3d8f5a889d62069e64c0e1c4efe29690b0992
        """,
        isValid = true,
    ),
    // valid: PointDuplication (point duplication during verification)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 228",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            04e585a067d6dff37ae7f17f81583119b61291597345f107acffe237a08f4886d4fdf94fe63182e6143c99be25a7b7d8
            6b572c1e06dd2c7b94b873f0578fcb2b99d60e246e51245d0804edd44b32f0f000c8f8f88f1d4a65fea51dbbb4ab1e28
            23
        """,
        message = "313233343030",
        signature = """
            b37699e0d518a4d370dbdaaaea3788850fa03f8186d1f78fdfbae6540aa670b31c8ada0fff3e737bd69520560fe0ce60
            64adb4d51a93f96bed4665de2d4e1169cc95819ec6e9333edfd5c07ca134ceef7c95957b719ae349fc439eaa49fbbe34
        """,
        isValid = true,
    ),
    // valid: EdgeCasePublicKey (x-coordinate of the public key is large)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 253",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            04ffffffffaa63f1a239ac70197c6ebfcea5756dc012123f82c51fa874d66028be00e976a1080606737cc75c40bdfe4a
            acacbd85389088a62a6398384c22b52d492f23f46e4a27a4724ad55551da5c483438095a247cb0c3378f1f52c3425ff9
            f1
        """,
        message = "4d657373616765",
        signature = """
            07648b6660d01ba2520a09d298adf3b1a02c32744bd2877208f5a4162f6c984373139d800a4cdc1ffea15bce4871a0ed
            99fd367012cb9e02cde2749455e0d495c52818f3c14f6e6aad105b0925e2a7290ac4a06d9fadf4b15b578556fe332a5f
        """,
        isValid = true,
    ),
    // invalid: RangeCheck (replaced r by r + n)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 2",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138
            aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f01427440617
            4f
        """,
        message = "313233343030",
        signature = """
            0112b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19a25617aad7485e6312a8589714f647acf7a94cffbe8a72
            4a00e7bf25603e2d07076ff30b7a2abec473da8b11c572b35fc631991d5de62ddca7525aaba89325dfd04fecc47bff42
            6f82
        """,
        isValid = false,
    ),
    // invalid: ModifiedInteger (replaced r by n - r)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 4",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138
            aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f01427440617
            4f
        """,
        message = "313233343030",
        signature = """
            ed4cf541094ab8901949ed51aa83fbda99e1d94bb4e401e5ec7083591125fd5b9d8bc2cd7c6b0748e22ee5d5daffe09c
            e7bf25603e2d07076ff30b7a2abec473da8b11c572b35fc631991d5de62ddca7525aaba89325dfd04fecc47bff426f82
        """,
        isValid = false,
    ),
    // invalid: InvalidSignature (Signature with special case values r=0 and s=0)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 11",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138
            aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f01427440617
            4f
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
        """,
        isValid = false,
    ),
    // invalid: InvalidSignature (Signature with special case values r=1 and s=0)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 18",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138
            aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f01427440617
            4f
        """,
        message = "313233343030",
        signature = """
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
        """,
        isValid = false,
    ),
    // invalid: ArithmeticError (r too large)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 148",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            044bf4e52f958427ebb5915fb8c9595551b4d3a3fdab67badd9d6c3093f425ba43630df71f42f0eb7ceaa94d9f6448a8
            5dd30331588249fd2fdc0b309ec7ed8481bc16f27800c13d7db700fc82e1b1c8545aa0c0d3b56e3bfe789fc18a916887
            c2
        """,
        message = "313233343030",
        signature = """
            fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffe
            ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52970
        """,
        isValid = false,
    ),
    // invalid: SmallRandS, ArithmeticError, SignatureSize (incorrect size of signature)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 153",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            04554f2fd0b700a9f4568752b673d9c0d29dc96c10fe67e38c6d6d339bfafe05f970da8c3d2164e82031307a44bd3225
            1171312b61b59113ff0bd3b8a9a4934df262aa8096f840e9d8bffa5d7491ded87b38c496f9b9e4f0ba1089f8d3ffc88a
            9f
        """,
        message = "313233343030",
        signature = "0201",
        isValid = false,
    ),
    // invalid: PointDuplication, ArithmeticError (point at infinity during verify)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 197",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            04f896353cc3a8afdd543ec3aef062ca97bc32ed1724ea38b940b8c0ea0e23b34187afbe70daf8dbaa5b511557e5d2bd
            dac4bd265da67ceeafca636f6f4c0472f22a9d02e2289184f73bbb700ae8fc921eff4920f290bfcb49fbb232cc13a210
            28
        """,
        message = "313233343030",
        signature = """
            7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9
            55555555555555555555555555555555555555555555555542766f2b5167b9f51d5e0490c2e58d28f9a40878eeec6326
        """,
        isValid = false,
    ),
    // invalid: PointDuplication (duplication bug)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 229",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            04e585a067d6dff37ae7f17f81583119b61291597345f107acffe237a08f4886d4fdf94fe63182e6143c99be25a7b7d8
            6ba8d3e1f922d3846b478c0fa87034d46629f1db91aedba2f7fb122bb4cd0f0ffe3707076fe2b59a015ae2444c54e1d7
            dc
        """,
        message = "313233343030",
        signature = """
            b37699e0d518a4d370dbdaaaea3788850fa03f8186d1f78fdfbae6540aa670b31c8ada0fff3e737bd69520560fe0ce60
            64adb4d51a93f96bed4665de2d4e1169cc95819ec6e9333edfd5c07ca134ceef7c95957b719ae349fc439eaa49fbbe34
        """,
        isValid = false,
    ),
    // invalid: PointDuplication (public key shares x-coordinate with generator)
    WycheproofSignature(
        name = "ecdsa_secp384r1_sha384_p1363 tcId 245",
        algorithm = SignatureAlgorithm.ES384,
        publicKey = """
            04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760a
            b73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e
            5f
        """,
        message = "313233343030",
        signature = """
            f9b127f0d81ebcd17b7ba0ea131c660d340b05ce557c82160e0f793de07d38179023942871acb7002dfafdfffc8deace
            2492492492492492492492492492492492492492492492491c7be680477598d6c3716fabc13dcec86afd2833d41c2a7e
        """,
        isValid = false,
    ),
    // valid: Valid
    WycheproofSignature(
        name = "ed25519 tcId 1",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "",
        signature = """
            d4fbdb52bfa726b44d1786a8c0d171c3e62ca83c9e5bbe63de0bb2483f8fd6cc1429ab72cafc41ab56af02ff8fcc43b9
            9bfe4c7ae940f60f38ebaa9d311c4007
        """,
        isValid = true,
    ),
    // valid: Valid
    WycheproofSignature(
        name = "ed25519 tcId 2",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "78",
        signature = """
            d80737358ede548acb173ef7e0399f83392fe8125b2ce877de7975d8b726ef5b1e76632280ee38afad12125ea44b961b
            f92f1178c9fa819d020869975bcbe109
        """,
        isValid = true,
    ),
    // valid: Ktv (Signature with S just under the bound. [David Benjamin])
    WycheproofSignature(
        name = "ed25519 tcId 84",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "100fdf47fb94f1536a4f7c3fda27383fa03375a8f527c537e6f1703c47f94f86",
        message = "124e583f8b8eca58bb29c271b41d36986bbc45541f8e51f9cb0133eca447601e",
        signature = """
            dac119d6ca87fc59ae611c157048f4d4fc932a149dbe20ec6effd1436abf83ea05c7df0fef06147241259113909bc71b
            d3c53ba4464ffcad3c0968f2ffffff0f
        """,
        isValid = true,
    ),
    // valid: TinkOverflow (regression test for arithmetic error)
    WycheproofSignature(
        name = "ed25519 tcId 119",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "4abfb535313705a6570018440cdec1a3ae33e51f352112fa6acbd0c6bc3ea859",
        message = "321b5f663c19e30ee7bbb85e48ecf44db9d3f512",
        signature = """
            f296715e855d8aecccba782b670163dedc4458fe4eb509a856bcac450920fd2e95a3a3eb212d2d9ccaf948c39ae46a25
            48af125f8e2ad9b77bd18f92d59f9200
        """,
        isValid = true,
    ),
    // invalid: InvalidSignature (special values for r and s)
    WycheproofSignature(
        name = "ed25519 tcId 10",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "3f",
        signature = """
            000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            00000000000000000000000000000000
        """,
        isValid = false,
    ),
    // invalid: TruncatedSignature (s missing)
    WycheproofSignature(
        name = "ed25519 tcId 31",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "54657374",
        signature = "7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab0",
        isValid = false,
    ),
    // invalid: SignatureWithGarbage (signature too long)
    WycheproofSignature(
        name = "ed25519 tcId 33",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "54657374",
        signature = """
            7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e
            39d4eef676573336a5c51eb6f946b30d2020
        """,
        isValid = false,
    ),
    // invalid: InvalidEncoding (modified bit 0 in R. Accepted only by verifiers that ignore this bit when comparing R to the recovered R.)
    WycheproofSignature(
        name = "ed25519 tcId 42",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "313233343030",
        signature = """
            647c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c281c2b1d125e5538f38afbcc1c84e489521083
            041d24bc6240767029da063271a1ff0c
        """,
        isValid = false,
    ),
    // invalid: SignatureMalleability (the encoded s was replaced by s + L. The scalar is unchanged mod L. Accepted only by verifiers that fail to enforce s < L. See RFC 8032, Section 5.1.7.)
    WycheproofSignature(
        name = "ed25519 tcId 63",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "54657374",
        signature = """
            7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab067654bce3832c2d76f8f6f5dafc08d93
            39d4eef676573336a5c51eb6f946b31d
        """,
        isValid = false,
    ),
    // invalid: SignatureMalleability (the encoded s was replaced by s + 2^253. The scalar differs from the valid s mod L, so verification fails even without a range check on s. Accepted only by parsers that silently clear bit 253 of s.)
    WycheproofSignature(
        name = "ed25519 tcId 67",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
        message = "54657374",
        signature = """
            7c38e026f29e14aabd059a0f2db8b0cd783040609a8be684db12f82a27774ab07a9155711ecfaf7f99f277bad0c6ae7e
            39d4eef676573336a5c51eb6f946b32d
        """,
        isValid = false,
    ),
    // invalid: InvalidKtv (Signature with S just above the bound. [David Benjamin])
    WycheproofSignature(
        name = "ed25519 tcId 85",
        algorithm = SignatureAlgorithm.EDDSA,
        publicKey = "100fdf47fb94f1536a4f7c3fda27383fa03375a8f527c537e6f1703c47f94f86",
        message = "6a0bc2b0057cedfc0fa2e3f7f7d39279b30f454a69dfd1117c758d86b19d85e0",
        signature = """
            0971f86d2c9c78582524a103cb9cf949522ae528f8054dc20107d999be673ff4e25ebf2f2928766b1248bec6e9169777
            5f8446639ede46ad4df4053000000010
        """,
        isValid = false,
    ),
)
