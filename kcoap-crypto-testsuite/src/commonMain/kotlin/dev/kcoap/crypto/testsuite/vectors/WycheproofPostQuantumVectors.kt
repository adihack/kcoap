// Cases for ML-KEM and ML-DSA of Project Wycheproof's test vectors (https://github.com/C2SP/wycheproof, commit
// cb2308fa39a7451e03405ef4796d62dc9924d82d, testvectors_v1), changed in form only: chosen by
// tools/gen_wycheproof_vectors.py, which lists the cases, and written as Kotlin, with a digest in the place of each
// signature that signing must give. Do not edit by hand.
//
// Copyright 2016-2026 The Wycheproof Authors. Licensed under the Apache License, Version 2.0; you may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0, and it is this repository's LICENSE file too.
package dev.kcoap.crypto.testsuite.vectors

import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.SignatureAlgorithm

/** What the key of an ML-KEM [seed] `d || z` makes of a [ciphertext]. */
internal class WycheproofDecapsulation(
    val name: String,
    val algorithm: KemAlgorithm,
    val seed: String,
    val ciphertext: String,
    val sharedSecret: String,
)

/**
 * A pure ML-DSA signature with an empty context by a [privateKey], which is the seed or the expanded key, deterministic
 * unless there is an [rnd].
 */
internal class WycheproofSigning(
    val name: String,
    val algorithm: SignatureAlgorithm,
    val privateKey: String,
    val message: String,
    val rnd: String?,
    val signatureSha256: String,
)

/** Ciphertexts that differ from the right one only after a zero byte. */
internal val WYCHEPROOF_ML_KEM_DECAPSULATIONS: List<WycheproofDecapsulation> = listOf(
    // valid: Strcmp
    WycheproofDecapsulation(
        name = "mlkem_512 tcId 1",
        algorithm = KemAlgorithm.ML_KEM_512,
        seed = """
            a3896e30892230a6c1dff667f8caee759ff84a08e3462ae484fcbca9971d7959cdc6c5ec65f10a5a24b5145aac863232
            ee3b2229ca3a6c4b9c8a2dafc315d9d4
        """,
        ciphertext = """
            00ec7fcdb617629fead7f43cf59a7d3a0b946b5c5f472407812c15c44249e52974483eb31fb6ce5e15728708ef24f78b
            b61bb5c8b6ebb4e8a96e5b898e069c499c44a57efb0907234597e810f4de40d85d6eacd775b83400937ac863cfe5d406
            469b8d3ca4f6dbe0aced60fbecb32588f1ddaaa08ba5c5b177ab51b548d8ae2218eb2d9b02b31cb4bb6e7754b6a74856
            316ad3e0394025f750412023a74ab851fc03171cada993c6469fa254b5d384edab1efe8f2efb6eba37c7ba7434bb2433
            31938849114ad398cf91038fb96c30a712f47e1c7183956838d487016f023bd9900a94c606edaa42bf0e67f2aedd03f5
            a581e55af29e24af061ba73da64c3869d7598a0c95c3c8330ecb4481cab2c85ccaaa366f99f3bafc980362f4d701a233
            d0967ded78e4f1874b42cda774b888d31f1671d6567d1636d5b2bcc117e2a256f343541c3e173e900b6d6c71bcd55479
            d23dee6b54e2fe32303c7955fa5f567894605ed75e65e54858222c0d065ba9231fcd82ab86af63c242d10d1d30b4176e
            2bb8169fbd7f03cfa044098853382083284ef8cecf05f9d0bd3d9af84f6df551e3d11e9281794d36a619f61e47901ea0
            dd695782241250f0b5c2a20d76d3afefcb11d015179d6a9a74121c448e315f507cb29add40da4eb05cae27320c4b18a2
            5d7af24ac7b0bdf7382143d4d02db3e7d016f9ff5638e0df7968f785ac8000c7545a1a70d6fd43cc3ba28d82e9eb6ccb
            391e094ba85a49ad6e9f8fd8faa9954062a5df13c69847bee485bc6624b40b8128fe911231b4ef9b4a22ced4f8140df6
            5a5b8180665128273fde02955a65921f0d1be139fbe1edf0ac01db1d2a5ffd95d63d33b0a7627cab4bcd37647238c801
            97d4fa88a7e34d4caa066dba2ae6fefff6a1e804a72d49ed443c29b2db313fdf25d98d0dee992befc4572f8b1eee0db7
            227b6e202ef69ea8340ae3690fc064d3edfd8d067934db3061767e4857e805e888294efa7248743fcaa1e01acdaf491d
            e408c58869bc9624c951103c079793be1edfa9442df4dece40eabb99e9b01410fc0108b26a13cd424cd9a9de5bafa1fc
        """,
        sharedSecret = "cf3bcfeb2679cb43658fcdcd01aa1505bcea1e72a165ccac7bfb66d9dc0c0e90",
    ),
    // valid: Strcmp
    WycheproofDecapsulation(
        name = "mlkem_768 tcId 1",
        algorithm = KemAlgorithm.ML_KEM_768,
        seed = """
            cbfc4405d1b2a3a386c94c25e0f2d5f5ee92cb0388ff4d6aa04223086d51c3fd24752da14c9fc3b8ae0d9e4a8b1016b8
            d8fc69e229c03ea2ef08a4ae0cffc37f
        """,
        ciphertext = """
            00e96c44eb5f5380d80b4cb05d608971a28fbe838b912b558bf9676c6c67c9692ed6ea063fc47b70d5d6004825c269b9
            cb8e68b5728d67f44844d97686a11154e3cbd4a6f9e47524d93d851bdce480d7762ded09be53d17cce3ee28dc5a06911
            c062b99b218355dd5822108c55e2c67f7ea0b74b6189b33b4589d8ff9d0c867d13edaaf1c5f724675320beda3e6acc67
            3c048fa04a1b30f899227d5a555e08a412a47b7db75eb118a8844a71b186880426f6bb6e77186d18e753cbcce93c9fb7
            6c729875b4d473eeca8dab9941969faef04df9ce3178e7341eab416d28bb7aee12bfb8f4c3df814eff45a0187329079a
            cfc41a8e8dba7b08d111f02e37a1d2b69e57eef808fcc6ae23385534a420a93dfb6a95c73e2f1016177c4fe9d3ced769
            e277293aaceded6d07efc7890eaa885bd1e73f9e5da2b9cfda0d44cbc9090705ac2ce3e7bcd7775b593c706e45ddc97d
            3a65d9b7e73673f9473df5bfec689671f73e7f6ee77c730a8ebda1f0b2c112a71904d6f28a51d8d479f8323fb485e722
            f5c4d5857e95989a9cbaf273efd04fc3cbde98baa9969e095e88accecfbd12ef2155497a5b15fe91a70d1106b91a5683
            63bfc2d6736cc8138cbc41ddf1e54fd40511e27d89e2c26c027b63c156e2bbb998faaed3d72186f0cc626dad39a782dc
            da2087fd13a9498e10b41b685646a227ea1166a5632c195983f4aba2b718b4074030d57126d34c38349892007acbea9e
            393b967dc3146b270f080a1f0bee90d65a095a6352a7718ed1717a8025a2bd38c66d120baf4247676a1fe044a57ce268
            c078f8ff46cc26fe4f9c7a03d6467adacb8418d26273662bce1f7bc00b906e0088e95dc0fb419e2232e85aac77b9e7cd
            563e604de5e1d3e9693dcd3b19865cf4250773691e7e0af9c2755cd31f49d1f96708f3ba2f0b98184525abb869e12d5c
            ea0ac1740181a875035300b05a54b8d42ee3b4ae92b06e43cd807e2b096c977f23c61ef8c989c52ed83754076dea1323
            f639250bef61bdf903bf7961cec89ba6942d9d0647ac9c8195d93ed8abcedf25754644035719a5a0a1c8c0798912726a
            9a8258e4c10ae7485322ed9ba331f6f090c4b492a4fcf53d753cd34f28ec0443fce0724f43c89a3942169d5099a8f743
            0f38691ebce2e3fe4f600d82c7ccedf60673f8e5d4c1a9f84b8b5b23f5ed63defb6a7205e0a8b105bdc6ff4568fc78cb
            4456b02fedb7f4c48f6fd6b69216a3319821039db40e19a31a0b0c9d471d5a7a73865d26f8be3595525b1ec4a8579efd
            07ea98e2602e2bffdfd8febc5c7b4c736d326b5030ccc6faf9420a9c156a8f4516b9fff675459dfdcd4ef85d7adbdffd
            60f4a39628e399cc752c2e99ab2f431dc765e7c9d206bfe32649fbef4ef48b1d7936fc74766d724350ee2245a8d5f23f
            bc6c7ed8b57168ce1e864e49d7f8c475dcda140bd42473825b3c72eb8c54780188813011e1962a503f9b516e13226de6
            375b204733b0192183c8f55e870e61cf8947c3191790bc0b657bc43aebc9d86c
        """,
        sharedSecret = "76c10bb1d86d96d7eb18e298363e51f7728e113f455df7d15017940ed3541451",
    ),
    // valid: Strcmp
    WycheproofDecapsulation(
        name = "mlkem_1024 tcId 1",
        algorithm = KemAlgorithm.ML_KEM_1024,
        seed = """
            8247c17686a8bc0b3afebe6bed1df1dc3ff7fa07c3670f624930235f20aecb4353ece11faa61f47d946ee501abb9a480
            29096de63b243a1794c4a760f98cc157
        """,
        ciphertext = """
            001d80376f40a555c9590838e4dd953cfb9a30edf7768f0f35b298c69eb459a42e081f79b419391b14347254849f1dde
            ac6d03975f22c9bd0e7a27cef18432e1d42b75d3845130cec8cd2387007116f7b21f69d196eb3340a44d4b3d92b2acfa
            420ce4654063d0e739ffb9238990c117454ed017d33bd63bc1c2da9adc52cb0fa2dc90f6f7482e3072f4d620d65afab8
            e908943dd7a4e91ed4e12b9147656a8fe758abdfa2d5d2d810edb4409ab09332b9dddccdc6cabf8d89633c609a0a005a
            f2f4fac6baf70315103825531f513f9fc9f6d088cf28b54ff6fba4725e6ee291131b778058a45ed49bea10c1aa0aed05
            796a3bc88a1a45bc63a01b3646521e7968bdb0eab72758a6f025411814013e123fe354484f4380a218f6f0b6876bf4a2
            25766890ab191b6ffdf84fc19521533b58cc518a5f40d7e2861e9a51c297e3abfe8b36674a066bdbb52390b6e2c91d0a
            6e1ae66210f3e700344d1a75978945ac9ef7fe72a7c1f6939690cd33e11ef3a9efbb9dc3285254af07121758aad87d34
            a85231b63f23a6b81a2e5bd232c0138ff574417d2b1fcbde45b686ed6348da7bb2cef151285ee52f4e0e214139f812a6
            8df69459706baf85e31a0073623c7faec1c0b99d86d34fd3a7145210c1870f37687f8d4c94849a22dd1099cd8c730969
            fcf8e1cc4c1af623f89bb0f2e3b6e4a4c37b6d4d7c8f66df8c384c66264e7a4b35e893cf7424642db20a844aef74a12f
            1dd244bd331101486babee54b326440f9f9b97e1f1a603146b42b8266a05781ec8bfff57bab186973a9b7bffa60ff246
            a01d2c9259950e94e9df25dca30c59890280636dee43f83510ddf7de2a5f77a78854cde70ead0943bac7895ee10d363a
            9334a1d502c282671161a2355f1d4be99a1f9f67e687b9851caf8a3db107940b1ab4481084f8a96053c6205a207ca190
            43f8d20090ef245557c6b7c1bd2065d2db7f8343acdcd9f7341491c665a8842c19e19d12ab36b01ec68c95bfd9226aa1
            0370ea1b71f08b326f7817a96c53132d7b5004fa00ecf1d6204198fc785b05438bc687cba235e5c2211d8e1e1f211664
            f240c3c2e4f4a1990943ec83ad80141beceba6e31384c0aa148783872593c0ce9e002cb2af6de35845dc1fcd6e7d5da9
            6b6e8cf3a4cab1d6490ad18203cdac1a77f608c8460d21230ac8470f841c6c17f5a1faff871c27c5a9e0e93a20b5c1e1
            7d8f7a5c74065ab192c33d08d0c603226a01b9f5976e0f06625baa7f90554ee805d7ee242cb54d3183758bf948ea3102
            4fa3aa368cfc8ba7df1474a4388e84e3f79617080a96ce3af88ce5e1b9ba02871c2e6a54d0fc05050295f5f9a638a63c
            51428bc935c7f539cdd90a5501b8832a3bea490657f026ec6745d4b30f518e6f4b2bee0afb65b34df1d81a4751aed086
            5b9cb01f4cdc65cab3ee1b3e988b23c0f2c63cb16e305d4c7b69a2ebac8471d6d61412004bbbd4550debbf64c49f5975
            df1f4bef53281fbadda4a5fb7dfa63e7261499a74c7f3af2026a997c1fdcde6c07fb3ce720a450f9de6970d612170624
            5e4cd2332247c6cce84085afbf7fab4f7f1fa98626646630e48e2dab8cb21661c306a22ebd7243beb7fc3c6cf57088a4
            0d05c2381fef655c42817f1bb95de7d20f38d02fc1e3b2d6852b2a8f3a4dd4a262ada59f48482e44468c10c0506368c3
            05ee4efc93d60adac26c13258739640890762077e771ecb57c01efbb895c65a9eb1a2c479f1ad7434377331738a20348
            40682de3ae673ce47e3e54172556a3a543066fd5e30473c33641ffe90144bbe15d68b5e8ab9c063f48edb3a4480356e7
            a7ddef32c60f0edffcf1c5fef4eb488476794f42af7b66eb01b19bfba59cacd157d485037b2c383add0cf2ff727c1056
            a466930e46e3f081af429a45e5ccdfe8e0f3c210474eb0156744c7d5486f761910083b6a8fba1898a52b112b96b4b338
            7f2f3e4000aa0854781b029e8c01f3f09f0cd361eaaa56a89b2a054a1805248e89ddc32dc8a3e53333595686e4e7b076
            340076a29c1c0f4f1232af35527e8d35f887e7fe524991b5b74da3b02dc26f7227595c096fd40541b86e7f0705cebd4c
            2a134c14e8f9eef94fa609a305e6a429f290404f1043c1666387df4bafc2308dc4eb2539c01dedc23d9c2018a9c5cdec
            50475a8f8ee32d9d13d79b304dcf69b949be7877fab4752b45b9ee04622123db
        """,
        sharedSecret = "c6338bf92f3930b95f81d87fe669fabc42aaa549e8fecfbfdbe237d739fe4d96",
    ),
)

/** Signatures that need a rare value or many rounds. */
internal val WYCHEPROOF_ML_DSA_SIGNINGS: List<WycheproofSigning> = listOf(
    // valid: ValidSignature, ManySteps (signature that takes 39 iteration(s))
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 39",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "3216000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "27819dc79244cc9746c4cad5dd0ac98035be881df324596462e7de1953c222de",
    ),
    // valid: ValidSignature, ManySteps (sample_in_ball requires 61 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 41",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "a53e000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "22d1c869ab8d882a5383fad3636d7ca2a19b01cf709d800d2386eed0fbd4c336",
    ),
    // valid: ValidSignature, BoundaryCondition (z_max below the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 42",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "4800000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "8cf3e8f30bd049e5dc1d0b199b1efbaa265f42439792eee83d524e43575f3259",
    ),
    // valid: ValidSignature, BoundaryCondition (z_max above the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 43",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "8100000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "7ae4e04f7f8c54a9000d4b2fe4800cedbd812af0509b8b9e3f6c18c4a40532b9",
    ),
    // valid: ValidSignature, BoundaryCondition (r0_max below the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 44",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "8600000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "c969f62fa46b4be27f2d7e576f361ffe4dc2ab3ae36f7a9df6fc314cbb8729a8",
    ),
    // valid: ValidSignature, BoundaryCondition (r0_max above the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 45",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "8000000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "c01d2b98d94cc324680ffbb247c8c60a1cf667fc895e0bbe3b999923ab534dad",
    ),
    // valid: ValidSignature, BoundaryCondition (h_ones below the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 46",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "1300000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "7c1db920e08cc9e58783c48ce3f093735de62b3686c4bda001cadda440dae28e",
    ),
    // valid: ValidSignature, BoundaryCondition (h_ones above the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 47",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "9201000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "f4fc8715094c4c94ec219e1041b5cd88c7d96656b19dae48da69c4b907c7c006",
    ),
    // valid: ValidSignature, BoundaryCondition (high_bits called on the edge case)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 48",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "a901000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "a7a8206fb7baf152b80e4eb2a8f5846edba0965da4feb6d3b663b2ad8a999add",
    ),
    // valid: ValidSignature, BoundaryCondition (low_bits called on the edge case)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 49",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "7205000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "916017601d6d5c6d0828686016ebd3ced8bbc16c40b066bcf928ba2d45f1d96b",
    ),
    // valid: ValidSignature, ManySteps (rej_ntt_poly (sample_uniform) requires 783 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 57",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "a60b000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "92d7aac9aa3125ee074c70c9dbff5b11f0fb4f773d2f579684e5ab3fcf825c24",
    ),
    // valid: ValidSignature, ManySteps (rej_bounded_poly (sample_uniform_eta) requires 149 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 60",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "8c55060000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "668b73382020d231dcdeac5aa8fe88a658aea2b0aff70cff9091c5204d5f6cb7",
    ),
    // valid: ValidSignature, BoundaryCondition (power_2_round returns a remainder of 4096)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 62",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0300000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "e2632c1ef37670bd1f8caeb8349edce16e479c5fac1989bf5ef01cd371402c31",
    ),
    // valid: ValidSignature, BoundaryCondition (power_2_round returns a remainder of -4095)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 63",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0600000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "4ca2a6bdd74dd56f8cb4d9be1836878a02dfc6ce988264cd1b1d328e5e330cda",
    ),
    // valid: BoundaryCondition (sampleNTT samples the value 0 during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 71",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "7514000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "e6e867de89881c68bf5c011655eef41b4717ac54c9990466c41e76df31c426de",
    ),
    // valid: BoundaryCondition (sampleNTT samples the value q-1 during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 72",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "7a00000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "02b79d0b67f0381884f647b9df4fe283e39c610f015b40b6b1dbf4d2b30fece6",
    ),
    // valid: BoundaryCondition (sampleNTT encounters the value q (rejected) during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 73",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "350b000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "35e48cac288a253bdd01e3d8aed741d6b07e8d32bde38b1fae171971b131c38a",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2+1 during verification)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 74",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "000000000000001a",
        rnd = null,
        signatureSha256 = "7c87999b75dec4c907fc817f026de8890b7b3075eddfb2b5cbebf1dc86181314",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2+2 during verification)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 75",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000040",
        rnd = null,
        signatureSha256 = "88b755ce0658d7798a4d21760639bbd19fe410b33f8f1a2629e5d270903b174e",
    ),
    // valid: BoundaryCondition (centered_mod output is 0 (coefficient is multiple of 2*gamma2) during verification)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 76",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000063",
        rnd = null,
        signatureSha256 = "42f2319333257b7ee804e1e449e39bdbd6358be44139bef3dc4dfe23b852afeb",
    ),
    // valid: BoundaryCondition (centered_mod output is 1 during verification)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 77",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000000000bc",
        rnd = null,
        signatureSha256 = "f906018277db5cd1772125c5d70c1f1464982278ed9835d158c7e8d1edd197e1",
    ),
    // valid: BoundaryCondition (centered_mod output is -1 during verification)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 78",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000162",
        rnd = null,
        signatureSha256 = "d0bc145b69b7104f7ef1cafe068bbd7e9d7ee940034347205d440d4b4aa05004",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2 during verification)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 79",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "000000000000023f",
        rnd = null,
        signatureSha256 = "6feec4a1714555b6012458cf7b9738aa99b63a4b145dc7b09d411aa24bbd2fc0",
    ),
    // valid: BoundaryCondition (signing lowBits boundary in decompose special case (skip r0 adjustment))
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 80",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000001387",
        rnd = null,
        signatureSha256 = "7100e0930d5934ca047911046e495380c72aab74b814bbd6c3ad34088c2d66b2",
    ),
    // valid: BoundaryCondition (signing lowBits boundary in decompose special case (r0 adjustment flipped))
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 81",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000001387",
        rnd = null,
        signatureSha256 = "7100e0930d5934ca047911046e495380c72aab74b814bbd6c3ad34088c2d66b2",
    ),
    // valid: BoundaryCondition (valid signature with maximum (ω) hints)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 82",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "000000000000003f",
        rnd = null,
        signatureSha256 = "9e8eef520edf0ead99f11a1c9bf0cfdd256cff729678b19ac7187fb85f2892a8",
    ),
    // valid: BoundaryCondition (valid signature where one polynomial has zero hints)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 83",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000001f602c",
        rnd = null,
        signatureSha256 = "81df4c3e853de30d7b25636da0d7e98db02a3809e737cc23d9fc52ed3f1ffbd0",
    ),
    // valid: ValidSignature (signing exercises all rejection paths)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 87",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "51838e29e8fe1f357a656ac106254856d8f0de83d39dd9c431334cfa6ac040b0",
        message = """
            6db38e80af5f19d9b0cfad58c727ae124e7da31ae385c6aaf6a19ab1e9e0fe891ec56f101824aba86d03d03dc3ff67e7
            3a9594c849518fa065cb20292a6df7f2
        """,
        rnd = null,
        signatureSha256 = "168715843ed39bf548c97db3b813ca1b7d9f404178a4d2c14d3af52b4447b8c8",
    ),
    // valid: Randomized, ValidSignature (randomized valid signature)
    WycheproofSigning(
        name = "mldsa_44_sign_seed tcId 90",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "48656c6c6f20776f726c64",
        rnd = "60879ebd4f33a5d8e6238983cca4b03abfafa716d836f2ab3f500cde36b3b1e3",
        signatureSha256 = "eb8b84c747ca9afff8368ce5705fe62d555fda39d2a992b0427e4b0b7f296130",
    ),
    // valid: ValidSignature, ManySteps (signature that takes 44 iteration(s))
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 43",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "bc10000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "ecfc8661b5f696ab5ad2ccca405a4e7f3d83b1f7ace95fdf5c1b830bf4bb39e5",
    ),
    // valid: ValidSignature, ManySteps (sample_in_ball requires 76 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 45",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "933a000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "b9c90034629199ab8deba43982d4f31f464ca0aa3c41243f4872eb07de42a7ae",
    ),
    // valid: ValidSignature, BoundaryCondition (z_max below the limit)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 46",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "8700000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "3b0c7a89c14176246995400d9bb9b02d86b1d5e4feec92c6c4f25b8532de59e7",
    ),
    // valid: ValidSignature, BoundaryCondition (z_max above the limit)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 47",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "6e01000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "76b0b39f41c19a3276a3a94dd69ab394adede2bbc2f3ea149b9d1c102551974f",
    ),
    // valid: ValidSignature, BoundaryCondition (r0_max below the limit)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 48",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "3c00000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "facafa123eb5d07715505f8645c95714d7265a5d891dee642b2c863331319c1d",
    ),
    // valid: ValidSignature, BoundaryCondition (r0_max above the limit)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 49",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "6400000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "bf1ea9780242b2038b2155a548d460222090363e6fd56f98f2a20e716c4a2db0",
    ),
    // valid: ValidSignature, BoundaryCondition (h_ones below the limit)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 50",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "2d05000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "a2efea9466471d0677a0438b7118aa82eacf9e3acaa46f9e0cc2ee2aa973bf9b",
    ),
    // valid: ValidSignature, BoundaryCondition (h_ones above the limit)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 51",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "9a01000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "c85ba39f1176cc26e0c608c8f1726f0508a8c00989129f18b88d2f1b6e6f764d",
    ),
    // valid: ValidSignature, BoundaryCondition (high_bits called on the edge case)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 52",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "8803000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "535fa6f13c9b568958d6285574ded795be070176822ff6165dcf5f72de07f96f",
    ),
    // valid: ValidSignature, BoundaryCondition (low_bits called on the edge case)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 53",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "b502000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "4db2225d517d7660323a8ce243398024938b25fea32d1fcd0e34bd400dd1cbe9",
    ),
    // valid: ValidSignature, ManySteps (rej_ntt_poly (sample_uniform) requires 783 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 60",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "c341000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "5fb6ae6b2f3ea5198eab0588d4b74480a08911651f5c8e685d2f6e0c2dac9754",
    ),
    // valid: ValidSignature, ManySteps (rej_bounded_poly (sample_uniform_eta) requires 277 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 64",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "4cce020000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "fd1b98da76aba545cfc6a3b9d0d405acf7a30df5d4baca26324cd633b6e87f49",
    ),
    // valid: ValidSignature, BoundaryCondition (power_2_round returns a remainder of 4096)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 66",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "4200000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "dcf792aac6b62c48edc12ff8694449255d19c8de209d3fa13c95bc2d81954ccb",
    ),
    // valid: ValidSignature, BoundaryCondition (power_2_round returns a remainder of -4095)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 67",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "4200000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "dcf792aac6b62c48edc12ff8694449255d19c8de209d3fa13c95bc2d81954ccb",
    ),
    // valid: BoundaryCondition (sampleNTT samples the value 0 during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 78",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "9107000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "f8b6031054989ec716b2f51f5d0cc688bb69ba13898443008463c278919c128a",
    ),
    // valid: BoundaryCondition (sampleNTT samples the value q-1 during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 79",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "c603000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "adb8752478215007bc37388f7856f1bdf52b139a2dd34f635e580dae7f26279b",
    ),
    // valid: BoundaryCondition (sampleNTT encounters the value q (rejected) during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 80",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2c07000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "ad7e57f115af2982bb52f092eb5b840608cee9bccb72ff32f222a7bd748713e4",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2 during verification)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 81",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "000000000000001f",
        rnd = null,
        signatureSha256 = "a2d3e5b8a7723b7d778e1f2c38e8b59f10804466f402c25a595e75f768e92db5",
    ),
    // valid: BoundaryCondition (centered_mod output is 0 (coefficient is multiple of 2*gamma2) during verification)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 82",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000023",
        rnd = null,
        signatureSha256 = "ca0d81934d0908f1c71922d0a14b9ed9859093dc3d5afac1311c4efcbd01dc17",
    ),
    // valid: BoundaryCondition (centered_mod output is 1 during verification)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 83",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000089",
        rnd = null,
        signatureSha256 = "8a6ef7644c870cac32553a2a7403bcfc70f1d25f3f7b00f26f7753aa7b314a52",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2+1 during verification)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 84",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000135",
        rnd = null,
        signatureSha256 = "33997a3580f15190a52117b755594a1dfb47f43040d21ed2ffc1152a0f1db0e0",
    ),
    // valid: BoundaryCondition (centered_mod output is -1 during verification)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 85",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000000001a4",
        rnd = null,
        signatureSha256 = "47f565456487f1cb0f22af7eb6f43482a3f9a0ee33542b094604afaad798fa54",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2+2 during verification)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 86",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000280",
        rnd = null,
        signatureSha256 = "0fb90c4a81aef344a3f1e623c8a266eff145c64cbc89ec10f36259cfb6e02440",
    ),
    // valid: BoundaryCondition (signing lowBits boundary in decompose special case (skip r0 adjustment))
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 87",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000633",
        rnd = null,
        signatureSha256 = "3f1432f77280ea125a6a6bb2e2f3ebd9440a9b12def447dedbae1a368174d41b",
    ),
    // valid: BoundaryCondition (signing lowBits boundary in decompose special case (r0 adjustment flipped))
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 88",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000633",
        rnd = null,
        signatureSha256 = "3f1432f77280ea125a6a6bb2e2f3ebd9440a9b12def447dedbae1a368174d41b",
    ),
    // valid: BoundaryCondition (valid signature with maximum (ω) hints)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 89",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000150",
        rnd = null,
        signatureSha256 = "0a4fd5fffe90894ab1ace3ebcf408f184fdeef92d3ee3abd2cf8e0e742ff6f69",
    ),
    // valid: BoundaryCondition (valid signature where one polynomial has zero hints)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 90",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000084",
        rnd = null,
        signatureSha256 = "2d91418ffd01b479e611827a9fe109197c4f46deebfbf05f13f9f297c099b87f",
    ),
    // valid: ValidSignature (signing exercises all rejection paths)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 94",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "9d881c3a88a1edf505eccd12c92f8d0be6fc3aa2d6e095e7873b45802955c4bb",
        message = """
            1a84210d357a88c86a11e31524ec0d2e76b9cf2b042516ae6242a02068253eb475a71d64c3d1080767b6f77676f6d662
            6604890c8f07acc85177d9475eb52220
        """,
        rnd = null,
        signatureSha256 = "c9620e39ca198fc2ce15aa3a462bef32b33186fcf8b812700499d7e54f06edad",
    ),
    // valid: Randomized, ValidSignature (randomized valid signature)
    WycheproofSigning(
        name = "mldsa_65_sign_seed tcId 109",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "48656c6c6f20776f726c64",
        rnd = "60879ebd4f33a5d8e6238983cca4b03abfafa716d836f2ab3f500cde36b3b1e3",
        signatureSha256 = "efa771a2cdd3df8c9867722c9d40bd43e297bc324d8e31919661e493b1ab4007",
    ),
    // valid: ValidSignature, ManySteps (signature that takes 31 iteration(s))
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 34",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "7503000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "ff8e67ef7e375ae2f6286177430910659d87bff180eacd838a80eb19c0ef8cbd",
    ),
    // valid: ValidSignature, ManySteps (sample_in_ball requires 91 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 36",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "a536000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "3191754f7fff58d30cf346cb4b9fb2fb88de72fdd5e65cbfc1dd484520a08e78",
    ),
    // valid: ValidSignature, BoundaryCondition (z_max below the limit)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 37",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "b401000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "0a472cc7446d1c92ed048deb94058de7d0150527359a7f259133b05e64c3eb12",
    ),
    // valid: ValidSignature, BoundaryCondition (z_max above the limit)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 38",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "0300000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "7b69431da2a2c30cc81e9f71c8744418eb04874449aec58c355f243fa5423b08",
    ),
    // valid: ValidSignature, BoundaryCondition (r0_max below the limit)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 39",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "1100000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "1cd8628d445c41132e4d80d6ad1903ad5a26f838309a16d464647681dbdbb3e6",
    ),
    // valid: ValidSignature, BoundaryCondition (r0_max above the limit)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 40",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "3a00000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "7cd54d56c97641d23415a52ac9a3cddb7e92843f681af4a148354976ed3f8200",
    ),
    // valid: ValidSignature, BoundaryCondition (h_ones below the limit)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 41",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "7f00000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "c596a42232fc6c34dbbcc444f87e987e986415c3ca2645f165899f69357e3c43",
    ),
    // valid: ValidSignature, BoundaryCondition (h_ones above the limit)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 42",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "c301000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "a6ff896dc6fe4ecaf826f6c40b78c254780c4f0c0f3e2f7a8e830e69a76151b2",
    ),
    // valid: ValidSignature, BoundaryCondition (high_bits called on the edge case)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 43",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "f100000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "ae091b199bc067abac3f8b6bdf3e3ccfe6ff8e657eb3721f13b8792dd8f86903",
    ),
    // valid: ValidSignature, BoundaryCondition (low_bits called on the edge case)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 44",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "b306000000000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "5930880da2f2adc700f990faaaa764c739452903202a100eafea78cbe83b9758",
    ),
    // valid: ValidSignature, ManySteps (rej_ntt_poly (sample_uniform) requires 783 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 53",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0c11000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "aa348864f7cf0b0deb3bad999504232af62191cfa961d742d5e110c3046e523f",
    ),
    // valid: ValidSignature, ManySteps (rej_bounded_poly (sample_uniform_eta) requires 149 SHAKE bytes)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 56",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "9a13000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "71fc46b5df38ba711f56f27ea394f0138e270af37d0a8a84d758258068426e37",
    ),
    // valid: ValidSignature, BoundaryCondition (power_2_round returns a remainder of 4096)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 52",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0100000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "013aff9243cd9169f1c0de0fe492d4a33c8368b74df3813438069ecc26310f63",
    ),
    // valid: ValidSignature, BoundaryCondition (power_2_round returns a remainder of -4095)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 58",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0200000000000000000000000000000000000000000000000000000000000000",
        message = "48656c6c6f20776f726c64",
        rnd = null,
        signatureSha256 = "5d7219218ad9650a426fe8e2785166ddc0ca227ef7a69e2a700651dbda27df71",
    ),
    // valid: BoundaryCondition (sampleNTT samples the value 0 during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 69",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "e400000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "f33977939eb21490d5cf1e956c0aa705f7c2a799cdc0e6147b44e56f17bcb07c",
    ),
    // valid: BoundaryCondition (sampleNTT samples the value q-1 during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 70",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0311000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "5c7b890d8bcebb6fcc116e0812271427a780c5510c9ef6edc7a47e5a01a5c91a",
    ),
    // valid: BoundaryCondition (sampleNTT encounters the value q (rejected) during matrix A expansion)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 71",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "3400000000000000000000000000000000000000000000000000000000000000",
        message = "",
        rnd = null,
        signatureSha256 = "f98db4ec70b49e477718cd4095763fe5ac27827a1c36f06942aedb88ad61b5b6",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2+1 during verification)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 72",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000009",
        rnd = null,
        signatureSha256 = "e087d549f20e74b0ad8e5816abf10d6633416a1452aa0c42142e26726e0df97a",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2+2 during verification)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 73",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "000000000000002e",
        rnd = null,
        signatureSha256 = "e166c7758c126afb26a9862d4ac353b150222845e3cdb01708f2a584d0d9ec1c",
    ),
    // valid: BoundaryCondition (decompose coefficient mod 2*gamma2 = gamma2 during verification)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 74",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "000000000000004d",
        rnd = null,
        signatureSha256 = "3fa5a4d750201d0ef8b23a5cf8b9bbcae69a2ba7823f9b84d1533dcf83463cb3",
    ),
    // valid: BoundaryCondition (centered_mod output is 1 during verification)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 75",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "000000000000006c",
        rnd = null,
        signatureSha256 = "318a4cf66570a2fdb16729ef14b2f9ca75272e6a52f0b2c08bcc446e3697c9ad",
    ),
    // valid: BoundaryCondition (centered_mod output is 0 (coefficient is multiple of 2*gamma2) during verification)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 76",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000000000b9",
        rnd = null,
        signatureSha256 = "94f48647764fd56e5d5ae77d4b431134ac345ca63153622c34fd68dd8e77c415",
    ),
    // valid: BoundaryCondition (centered_mod output is -1 during verification)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 77",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000000000d5",
        rnd = null,
        signatureSha256 = "8d7f505279ebf3c45d1524c893e0970956885c341304619c46a7cb1e0005b321",
    ),
    // valid: BoundaryCondition (signing lowBits boundary in decompose special case (r0 adjustment flipped))
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 78",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000000003d3",
        rnd = null,
        signatureSha256 = "ae11ae6765134b2d7e35cb3349dd7e179fea5e6e87cd18d9e745aa5897750561",
    ),
    // valid: BoundaryCondition (signing lowBits boundary in decompose special case (skip r0 adjustment))
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 79",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000000006bf",
        rnd = null,
        signatureSha256 = "b91b346f29807f6dafc577671091ef890a56709862d5320ee35c4acdc633a43f",
    ),
    // valid: BoundaryCondition (valid signature with maximum (ω) hints)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 80",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "00000000000000a2",
        rnd = null,
        signatureSha256 = "3b7148768fd68744fde182439890dc1559e01f57f441b0bdb675622e765a3eea",
    ),
    // valid: BoundaryCondition (valid signature where one polynomial has zero hints)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 81",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "0000000000000000000000000000000000000000000000000000000000000000",
        message = "0000000000000147",
        rnd = null,
        signatureSha256 = "babeb48dc51879000ba272303bbaedd167fcbdc1288b53cd66ae2b7b9e1beb7b",
    ),
    // valid: ValidSignature (signing exercises all rejection paths)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 85",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "8c4cf531c6d42b744cec189408dfaccbd7b5c89a71c91e72777ceb718050e457",
        message = """
            481192b3aa7eb314dc46d6bf26b266c5d8c4699f675067c03b8dc5b568596f9cd4f249fba4d0bfc53cee3b03256c5194
            b3d4db2abd26ef58b39162811b299c12
        """,
        rnd = null,
        signatureSha256 = "56625e1793746e0dd46189a72f4901cf29123e86e4b6f7ad327951b6a146e27a",
    ),
    // valid: Randomized, ValidSignature (randomized valid signature)
    WycheproofSigning(
        name = "mldsa_87_sign_seed tcId 100",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        privateKey = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
        message = "48656c6c6f20776f726c64",
        rnd = "60879ebd4f33a5d8e6238983cca4b03abfafa716d836f2ab3f500cde36b3b1e3",
        signatureSha256 = "dbb63950574e07ab85aadc96b5f128e59bd01c546930d254d66c7ae3deece626",
    ),
    // valid: ValidSignature, BoundaryCondition (ct0_max below the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_noseed tcId 64",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = """
            492a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c
            2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c635322d5bfeb57469d890eb2673c6cb270501bc043182c152f4c4f781ffe9a6c
            75ecddec8bf62036286f66311d8ca1a947e90c9b3c2846a51d6754d46fa78cfe042751e2028140a68941424413b18d00
            a3648a98258b1062a034664b0028dba26942b841c0404684923004a58013a02c1b2825d28400d39289110364c9141281
            446ecc964080008962262244088044901182905142260521302a0ca685c0242c92244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244912254992444992245092280982244992
            244992244992284992244992204992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992144994244994044992244992204892044992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            2449922449922449922449922449922449922449922449922449922449922449fb1e835f88e79f404b263be19590dcee
            62c85f3d5f0a41b2497d0be9a7291e8959b9d4b949500165e46e7bff9434bc6c7a0dc5ee5d1d9ee7708128615ec950ac
            58ea191af3c14b3bf54a87883b32519f688604a7c80546be28c85310003dbc955ec03d8da052fec852a10e606eac4f0b
            f4d47a072a6b00559052a7b7568cfa10512faf1df53ca3229e3125796b6520f42e6858930c0c59dccef8c917e49aa9be
            42ea8e78a4cefe75e6e40e38cc96fc0886a66ad3cb06cf030b680ae81fdfc200afcf164ebdd885e0ccc6bf5afe26189d
            03c0d9c6ed9504e50d845f4011e03a3079f8dd1e8c838a4b2f7af5c9e3689ac87f3f91a6ecfe7a8dc63d2c7afeab9277
            b6a3a7985ca652193d6edfa9e27f38740174941bbeb2378c0c34ade18e425363993d8015fd0c8a7ff087ca7ca397077f
            fe4e668f10478064b729360e820b00f56d865fd9875ec1eb3de312e28da114488329f71e64c4253b00f48f96f65179f7
            83234f61a80861d44016033d5485e307e5c96bedad6bce4c5aa130422117b0318de0da6bbec75035e030896035c43b29
            092aa14a3e8d16bc6e18f581ad64752df20d3c6ef21abedb61f98c5bc98fcf84c8db9ecfd40489da05c07fefb0106465
            54f9fd44d3f338c63084da4f7cd1ac325e6b555aa312e73d6eab60b947f7f909e71830cd64f1ca30486cd133598d4941
            16e3326876ac11af3cd7292e8da767f7dd6c381fa2934bdad8992c210f8eef27fb15f42938b64124bf7d0fb3c7839b2a
            4f27f710839b1d18026215e04eee23dad79df2e71f53070e0ff8579c5d0a13a5567ef756879c79c8e2c10ae4a680a386
            61c74f6b116e0e9ff5c726690787738f5fb0ccaaba3c9e742abb337a074cc38df697158466fd95efe41c66674d6cf51f
            6860e2cc93fa0352a2cc50fe5ebb73ccf76f349bea4a7e6a9d9c7aba34fa7ae20ca4de03c3fbd38b6d2321df59d1db6b
            883bd7c586b713a4275e4921145d85b8b728eb35937649caea28078d28f5729e6fb2fb524446f6f379f1e0130886796c
            89e1e2a2e279e64c123028094bd0ea356be43f91b32e700754fb8b9b2dc9611177204f6f85e8870aa9618599ad327889
            d5f4b3c18fe06f98b712d5628533491fd1bdfb39c6c1c83004f105f2a2a6703a2d669d24d6f8887c6a640484847f6556
            90a26aa2571e01d7d97f2c7a21b7ea39c537f7d80debcd29a3a75d089dc0bb01664c6e2170a89ca2cdb2d6106cbae276
            95447723528ffe3705002905b26eacbf4b51df01ddfad69de1a5953e74665583e84985a97c0c61467f5cc8bf9c4a7a0c
            387fe26de2e8d9e455dfa792dc76f64542bed7d710e09d4f499c665d2e2efb8c27c174dbd2919d49afd80e7df25a6554
            2184f289cf84ebdd12b3094c307af640bd0373a15205630362aa0c8b727fbdc2d80288121d2dce33bfdfe06892c54be0
            812c93ad1e018fbad53a8f8e2657b51fd35deb0fc75ee506c666811059d9ff50b04da869572d877d2dc56f30a4bbfc11
            1fbf9edc85598621a2666e54260f698d7c5b730f49d564b1df0456aa86a67f6e279a51477a0a05eb0a439509f209b496
            99fe0b5a1ebbfc0f2385936c08bebecccf7b9019bcf35352be944820c918ce787919c675f90a9211bce63ceca536b36a
            5ad10aacbeaadf6ab7e4aa30f2e17942494e6adb8d8055ef56151078228debfe239345a23e044fa4ae530e0761806c61
            edad6bd830d300e31c768d7e4ad964b136dacd7a7c03c8271e36003100b31843d8778d56be8432c82dc9821ef7bd6d9e
            a01c2edbb6a951500778335297d8b1044d880d33b7334ce3dc397160911c8987b03cd3e74d3f9b8ab6f643ad3e9a666e
            2f3b267a5ab3be7df0aff6d0a376469379ccec83b7a1a9b5ce8fa24021fee8ac649876998f71f359002f3980b6c2c5aa
            6d00b5618cddcd9fd3c8e228c948f6c17a09c6bfa8f06304e0b075317399c362049d5ae7e85ad7c0a3eb91c9312c581b
            9997b144b837b99e89f1809292ee1c692db9985f43613f802aa1bdab74987c2f4e858f46d8e8f81e508565715c88ca54
            a1eb55adc40cafb32aa4fac69b1e069e3df8a9aebdb51f5077d86193502cd8a291a85ebf7e0588e2ba8f2684ff01edf1
            dae6e56d3ac5f6377f183e5a0dcb1620439b55c383a74c5a652b085c82a40c38f21f23e7b17da9f456cb89b9a43b1420
            52815e02825b71fccb2a792f34b41c837d3c3b682e5edf4ce308ebf72dd3d8499a871174d36e5cc98a02fdca24b2584a
            2b3f548d9693e6eb5ef18f3e494335d99d5ded1c2cc0fb4d08933d89795d03fd73ed7a99d46e793934651700706ec62f
            8eda47ab6af8275a037f4ac12f6fdda8
        """,
        message = "e4449e0400000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "942a10f4a199e9333938a4fe62fe58b41ab8b3dba8f3e0c9c6ddea38c8d1cd28",
    ),
    // valid: ValidSignature, BoundaryCondition (ct0_max above the limit)
    WycheproofSigning(
        name = "mldsa_44_sign_noseed tcId 65",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        privateKey = """
            492a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c
            2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c635322d5bfeb57469d890eb2673c6cb270501bc043182c152f4c4f781ffe9a6c
            75ecddec8bf62036286f66311d8ca1a947e90c9b3c2846a51d6754d46fa78cfe042751e2028140a68941424413b18d00
            a3648a98258b1062a034664b0028dba26942b841c0404684923004a58013a02c1b2825d28400d39289110364c9141281
            446ecc964080008962262244088044901182905142260521302a0ca685c0242c92244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244912254992444992245092280982244992
            244992244992284992244992204992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244994244994044992244992204892044992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992244992
            2449922449922449922449922449922449922449922449922449922449922449fb1e835f88e79f404b263be19590dcee
            62c85f3d5f0a41b2497d0be9a7291e8959b9d4b949500165e46e7bff9434bc6c7a0dc5ee5d1d9ee7708128615ec950ac
            58ea191af3c14b3bf54a87883b32519f688604a7c80546be28c85310003dbc955ec03d8da052fec852a10e606eac4f0b
            f4d47a072a6b00559052a7b7568cfa10512faf1df53ca3229e3125796b6520f42e6858930c0c59dccef8c917e49aa9be
            42ea8e78a4cefe75e6e40e38cc96fc0886a66ad3cb06cf030b680ae81fdfc200afcf164ebdd885e0ccc6bf5afe26189d
            03c0d9c6ed9504e50d845f4011e03a3079f8dd1e8c838a4b2f7af5c9e3689ac87f3f91a6ecfe7a8dc63d2c7afeab9277
            b6a3a7985ca652193d6edfa9e27f38740174941bbeb2378c0c34ade18e425363993d8015fd0c8a7ff087ca7ca397077f
            fe4e668f10478064b729360e820b00f56d865fd9875ec1eb3de312e28da114488329f71e64c4253b10f48f96f65179f7
            83234f61a80861d44016033d5485e307e5c96bedad6bce4c5aa130422117b0318de0da6bbec75035e030896035c43b29
            092aa14a3e8d16bc6e18f581ad64752df20d3c6ef21abedb61f98c5bc98fcf84c8db9ecfd40489da05c07fefb0106465
            54f9fd44d3f338c63084da4f7cd1ac325e6b555aa312e73d6eab60b947f7f909e71830cd64f1ca30486cd133598d4941
            16e3326876ac11af3cd7292e8da767f7dd6c381fa2934bdad8992c210f8eef27fb15f42938b64124bf7d0fb3c7839b2a
            4f27f710839b1d18026215e04eee23dad79df2e71f53070e0ff8579c5d0a13a5567ef756879c79c8e2c10ae4a680a386
            61c74f6b116e0e9ff5c726690787738f5fb0ccaaba3c9e742abb337a074cc38df697158466fd95efe41c66674d6cf51f
            6860e2cc93fa0352a2cc50fe5ebb73ccf76f349bea4a7e6a9d9c7aba34fa7ae20ca4de03c3fbd38b6d2321df59d1db6b
            883bd7c586b713a4275e4921145d85b8b728eb35937649caea28078d28f5729e6fb2fb524446f6f379f1e0130886796c
            89e1e2a2e279e64c123028094bd0ea356be43f91b32e700754fb8b9b2dc9611177204f6f85e8870aa9618599ad327889
            d5f4b3c18fe06f98b712d5628533491fd1bdfb39c6c1c83004f105f2a2a6703a2d669d24d6f8887c6a640484847f6556
            90a26aa2571e01d7d97f2c7a21b7ea39c537f7d80debcd29a3a75d089dc0bb01664c6e2170a89ca2cdb2d6106cbae276
            95447723528ffe3705002905b26eacbf4b51df01ddfad69de1a5953e74665583e84985a97c0c61467f5cc8bf9c4a7a0c
            387fe26de2e8d9e455dfa792dc76f64542bed7d710e09d4f499c665d2e2efb8c27c174dbd2919d49afd80e7df25a6554
            2184f289cf84ebdd12b3094c307af640bd0373a15205630362aa0c8b727fbdc2d80288121d2dce33bfdfe06892c54be0
            812c93ad1e018fbad53a8f8e2657b51fd35deb0fc75ee506c666811059d9ff50b04da869572d877d2dc56f30a4bbfc11
            1fbf9edc85598621a2666e54260f698d7c5b730f49d564b1df0456aa86a67f6e279a51477a0a05eb0a439509f209b496
            99fe0b5a1ebbfc0f2385936c08bebecccf7b9019bcf35352be944820c918ce787919c675f90a9211bce63ceca536b36a
            5ad10aacbeaadf6ab7e4aa30f2e17942494e6adb8d8055ef56151078228debfe239345a23e044fa4ae530e0761806c61
            edad6bd830d300e31c768d7e4ad964b136dacd7a7c03c8271e36003100b31843d8778d56be8432c82dc9821ef7bd6d9e
            a01c2edbb6a951500778335297d8b1044d880d33b7334ce3dc397160911c8987b03cd3e74d3f9b8ab6f643ad3e9a666e
            2f3b267a5ab3be7df0aff6d0a376469379ccec83b7a1a9b5ce8fa24021fee8ac649876998f71f359002f3980b6c2c5aa
            6d00b5618cddcd9fd3c8e228c948f6c17a09c6bfa8f06304e0b075317399c362049d5ae7e85ad7c0a3eb91c9312c581b
            9997b144b837b99e89f1809292ee1c692db9985f43613f802aa1bdab74987c2f4e858f46d8e8f81e508565715c88ca54
            a1eb55adc40cafb32aa4fac69b1e069e3df8a9aebdb51f5077d86193502cd8a291a85ebf7e0588e2ba8f2684ff01edf1
            dae6e56d3ac5f6377f183e5a0dcb1620439b55c383a74c5a652b085c82a40c38f21f23e7b17da9f456cb89b9a43b1420
            52815e02825b71fccb2a792f34b41c837d3c3b682e5edf4ce308ebf72dd3d8499a871174d36e5cc98a02fdca24b2584a
            2b3f548d9693e6eb5ef18f3e494335d99d5ded1c2cc0fb4d08933d89795d03fd73ed7a99d46e793934651700706ec62f
            8eda47ab6af8275a037f4ac12f6fdda8
        """,
        message = "e4449e0400000000000000000000000000000000000000000000000000000000",
        rnd = null,
        signatureSha256 = "c3614cf18fa9c19471c20b601f13955d4792c0507eb00d76f1f3a7f2323d19c4",
    ),
)

/** Signatures that are only just wrong. */
internal val WYCHEPROOF_ML_DSA_SIGNATURES: List<WycheproofSignature> = listOf(
    // invalid: InfinityNormViolation, BoundaryCondition (index 0 is exactly gamma1 - tau*eta)
    WycheproofSignature(
        name = "mldsa_44_verify tcId 125",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        publicKey = """
            db9ac67708f2ba0fac1f92bd802f9be89ecab966feef59872a1a9ac90b1111170a561290ae86b13968f2506023c014ba
            09fa449a26e4e9d35595e73986506cc8790e4d07a94d6c736f7ae78cc5e3e3cf025ce06a09252bef97fe92e94cbd107b
            1844d1a7c690d88bff9e9336f8f58e0bd5ee384de9c7ffbb149a6fcd87c77288601d8843e28e0c7a60149d02ebc57b18
            3c39888d98b61cd8ad48135ddb8a1666743bb689f44c1a92d52017b6a8fa493eeb839dffb086a9a6c399b194a52f0e41
            64c96ff8a2a54337de24350a866b5fe4195257778e72511221778f1eae5fa93ed3532f696b9b0767aded85f62ea31102
            7c7f5fc4182dcd2864b1c26bd6dcf72ebdedf70471327be0ea1c2ae53e46489c6dbefa512a78fdd7be0ad3ada16a7f7b
            1ece49817b44868a2cc234bfdba556c32cc92ec2c5e8a5d206f2e4ee372d41681e67d1b7e7b0061870c57f600fafca85
            f98aed8ce4ba76bba961f9ed56e563220d3ced853b6b28e7527da0e0912bc932a23c8bab811429bbb4d49b2770bcda44
            abb932b11c0a5866409fce39fed2b459c86c8f6e1ab0aefc5879503f4b21a49b4b2de6760c9b6aaf041144a656a26af3
            9f4578e1d482ddc1360ef751d9784b860ec373d415360fe99f32e126a2ac1243430e8bed1bc90b19b3d219c2712edcf8
            1c44b4331f6421088e662b695e1fd8fa5091f616ab60af70f159b63368f1ac60d77b279ed47ef7f24ec2044bb6c2bc76
            d933ecd568f7e663392afc1d335abac6c03670adf87747dde90052f5cd45f7d30f43a4dc3c500ceb658fce235c171240
            baca1b5a14733d774b9416c540f53eb83481afc98344b12a4309e6222b08d978430467497010314c6f6b8caf65361c21
            6106395275a67d7500dbc120f7918c6f8db7aa63fa965b4a22c70dc88f727d768ce2bfc7597fd470184e1c59a6b2e120
            4cc8c3d052c594d5771e0ccc8cfb191f47038b1c0672f07caf4747562d3d76a9816fb1def1391cf0f05fcdbf2a0eb6c2
            1ac24b26e74ee403133e80a79313ddb02c1fa386c6dd1d420195343e3a104aff6d60887f7304fa9e3bb59bb55f820dd8
            5b1445c54e9a38dc1c7f3b88eb36a9f48d13455e51c934825ff3cd8bedb2b5422344120399eef83a360b83440ebdd8ea
            6e01c95159e3735bb4408500caa785ca4049891c7331c4ea31ad9060ece768fd339e6904f88e27bad3b28845687be2cc
            9314f300fda56fe3ff2508e54c59123b068f86fe00213d5af8da1b1735423ed688f097c306dbc121b81f532fcaf872d9
            f80596642295d6e4bead478644081618ab903b39e9b5e7cc0b5f2742d8337b18d4ad4788db7443e946cafc1762a5da84
            070e8c2fd86d6c633f0b44ee234ba11b9e1440c94a08d0437015279690405353059020fd2f58f15dab18754177244adf
            b81ceab79c7840bf3884a3d364afc8c453a425fd8c5378eaa7445f8c6256bfbd03a66c53e8cf27e2c52f14ef3294afe7
            9cda408f5dff933ca0211a78a4e3be3d9a932558ed71ed19bbb57f87937fa3d4a78128491ff096a261045bdd186325c4
            2caa8c7564195a4d2499a1c17d21a52d1aacd221d9c8a1866963a20390f2fd43dcf56b308a1c01c38091fd3e04c12b69
            5de497d48bcc268d50cb0bed793b8e6937e8d533afd568521f1c9377a3804d38e785674d7ce868d289938e33dda6edc7
            6d25b15fcb38852b7803cfe62f08d9fbd070957c4e6f134973964c9dc009985c8501e7d8f72e7ec285d5289fdd07f64d
            62acaa9737b039efa7a9d1d175577c6bcf9dddcf692877af38e75263bebe2453155be61f0723c274388a532abe29dd70
            23e327085f4c9dda41839b7b3357ab9d
        """,
        message = "496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465",
        signature = """
            4306c1ff560b47c42a617a9db965fcedbbed1360e33cb6f96c19915a9bcfa44a4e00788f5fa289bbe440946cefed6114
            88d72cab282dc1ae19799b67f6f25a9fd6adf0029778495e47469af5c052b9ab962aeb556f014a062dd5c0437ac9c0ff
            116bd8070abf1e29ea3bcbf51cfc16a5d31a07c5ffa6f5f04c1b3d06f85e9d9f7a757ac87bffb0a07fac9802649edf73
            6aa6c76d0482862a4786992735efda26ba2a312d7e2dcefe2278b4d32efc6137608e6d1964f19747751a4ca80f16c0e9
            45ce5f1da6483e343b36ca240316d01ee9b1ea8045d845f31ba7eabea0b4b537eb24ba17951d7b5939be0c54f8263ff9
            30503bfa07ea8e1a14fc056e8798e38eff75b86c444dc363461a7f04fcaeca4dd397a1110e498a9904b60d297f650e47
            50b77a773a7994869b2a85b176faac6f3c540fa86e086751e9587c3bdc403c91eb6714004246246d30f72c3d56c0e0fd
            f1b77955f909275197ac520998c7566446eaf3385b44033a37c4c22ed0cecd8d97de217bf2bf855e56a4105cf49e2911
            558f5f571d6172528872886909814de6ae1b47fe73566893d5de2d7379636d27bd17af9fd38a37a4a75bc828f8735855
            c60212a8f9b7b878d5505558d3960485119d4c82b1dbcb4fb7c0de6826d31b1cc04dc9a6dfe5c8dded013bec6315df29
            ff987349decb5c86ee1564b8fd169f8b53ec3ac6c10c5652965a27f8114009ce58c55f00d1a9f5dcc51818356c2bab6a
            d1d7ca733d8b38a69af5b0634a45a765ef466f3738140c8f837dcf83c6101eae494b9ec0d44a5e42ced9f71f47d3175a
            bc3142f9ef687546664db946d4a546e55535834b2402c61b2eb0098f05822877f84e899f23dcb2ce30c2b4b57c11b95e
            f4b85f76c23ea2b11c3603239579a201f5d8a905df35264de845b4ae9bf0c65b7c58eade00aec6acaa6cd0778e63cc51
            4331c366f50321261bc27a23bb1be4b5569bc5fbb0f76e9e9c76b4effe465d92bf1c8cb10f7bc96e50dde040030341ee
            b73e1fd2b06f828bbe4cfc644db8827922b7d547e83b29966aee923dce8e2b8ff89ff3cfdc1fdb64592095989bc774d8
            56f37e0096befc2f733f675b0a212bd9e538dfca00afce93d124be4d4c8b963d788a362257adc515e2e1e6eb99e065e1
            8f17221ea62e2a75b07a0af2307045d2e74da11e293acff539d8f4177ec5ebbd196bf99c018deeb5088fcc7a8dea99fa
            5ba1a1178abc5adb0c02d9cce14de52ae04e36b63b31c2db5afa168614a569f21d9c91d460c878c4a839b77dcb2ab4dc
            b9854b80c687dcb8203eace477edd7993050d64e2184cfe18ff2116f6ee1bbac6a718470b0ae9355f8297d59e4d90007
            df5adea5fca80b63780405bec7b70c8b6197295627f0ff7e884b315546417bca02e77614aa7e7f94682e9a68dd95ac49
            669bcc205068e8de9253b52fd0b78a2da79ec1ca6889034c8d038c20f1cde2ae188d69c6d76f261018a9418bf01c1450
            fe5c6a7aaa82c033f3d1dd5e01b94e2a94642d7cf6792787bbfc7845322831abe6ac80ae10484ed2087ae8124e627176
            403f8869be765d322c614a32fbbac76876f855ef9ee587d882750aecd31f97d68eeae9980de83a3b61fa66d48f9020da
            5a66f1ea82060fe6cc191881685d946ad2c501544b8e066598fadcaf9986b38313f187ab03e9c34656bba31668495146
            c87d6de4edfb637da6e46d9eabcfdc6d954b8c1bcebb7ee56318fff619660abdfb245a4fc2de6142d270c5dbf97307a4
            76a3d3e07b6b9da3380f8c2cbb6bc9ee814052d6fae79ccaa7a33aece2d9275ba6e7d9f90194a914d5c1fd71bd5666cd
            3737499e3f32b0e051434b59c3bcfab25b7ea037a73462ab85c05c94126832912ab9ea0940d5d0645db6cbaffc7ed8fa
            d52f2e80f043d8e88c70e0778694cc74c36252b00fc0443df2953117e12a9e8a0fd29aefb9a8cd54f583b274b22a2bf6
            eabd493829d1776a9a6c2f76ccf5d5be6f9903bcedc2d7f402187f94112177a9f4230e6304e3ad83359db27d556e0d51
            a6681d73abb1a1082b910d93b40068872cf14336a9f73fc07b85411eef769033268d32b6886b79712682909fc1d57851
            151e402616cfc8f0b1df1dc86f23566fc55262eb273a3f73ad5fe48da3e4a80a0e55b6717221b4064f107a49b5260fd1
            289a65a4de3ccc1646d8c4ca0b89cf8274dfb93732bcf55963fe38a15c04660bf51dbb9e7d5cb20da1790bb74df700c3
            0d7acf0f59c5e0a272d49772aacf5cff943425a18f12ae7195123159a4ab12d1fb223f5edf428fbb1a51fa82973cb448
            04e8a423d804365b3691db94a3cd2e00750c03d61d498f401db14cdf4154f3ebde0b9e2d983376a378d787488b4ad4c8
            5552955cfbd326acad924e42077e70cac7e5db97cf9a63c690d07e3df5ec67ede5eafc02a8673bda560f298a58b8a240
            f36fa407c5ceba5ad5a1d07a3bd4dd19907a96585b8003dfef899f000bb3e1b45b0e924b50d2032d5e6eeaa47778b697
            912923bca61a7fd36707bd544c2010a9ba6c1f3665c5c7544085a772f1fbbf8cad1b8114d6db704788e0f1dcaf2231d8
            b1db75db8406698131a7db431470983a72839f69a92ddd0c0e4c1edade8211749f4dc4dadc6c35dce4c1eaa80a608b0d
            f6f858907dd6b3dc30377fe6baa85be8ccdca13fa9e6d138f4a7935e42b9a7bf20ebb75c3f8589e7597c425eaaee7dde
            fd433d1cdfb3edb5f365520fd12457c817cbedad624c0c484481e82ca54db7315fc5e37352cc2fa7e83c005bd5d6f658
            7af1c2eefd17d4fe1a2e7af9f122347fe1d1409a939f6767cf53a1f66e1cc9e7a9f57d0bc84e5623acb332b5edb1821b
            8b3dd916a1bf7c1aad3d8987a7e6c5a2bcc464a6f8809ff40e8a5f0772c3d65c2de6cf21675b8a75e77852fd4ba33850
            3161f0e639b5ee066a1a10852e8460b8770534fd32508998cd706a25d220a69fec1ec77ded236b956e84e58a711d8c67
            bd7dad7c93dde38d3fc34bd673a8eada05f649a5fc59f412981a1cb8c18b505930e78b2c2a5cb642be25ebba5180f781
            7b3a557bc77d2e1c02c9c7aef787e00b4dcc92f8e9c02331eb0fe0af7a1e707fe7bdad99e265c3ff4f5ea541b5c2d190
            d66743d843f91f1fc417f12354c0520072f7c4bfbb4f4068ad8212255e724bc8c0ba8853f1d2c547d04ddb7629df18db
            291c052515bc8cf71dd8955db6470f6fdce0b3424e0f49bdb15fcb60ec4434715f5a414ed242278deabd9e107028cd29
            950520f1b5e2d013291fada06eadfa111bac37fbdafe2913bb5bf8df6dce243102050f1e2b515960909ca2a7b6becedb
            f6ff0313343d6c7b99a2a5adb6cffb0b222a2b3366697d898fa9abb7cde7f2080d134347595a696e7d8696bdc0cfd3d5
            eafafe00000000000000000000000000121f2f43
        """,
        isValid = false,
    ),
    // invalid: InfinityNormViolation, BoundaryCondition (index 255 is exactly -(gamma1 - tau*eta))
    WycheproofSignature(
        name = "mldsa_44_verify tcId 126",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        publicKey = """
            db9ac67708f2ba0fac1f92bd802f9be89ecab966feef59872a1a9ac90b1111170a561290ae86b13968f2506023c014ba
            09fa449a26e4e9d35595e73986506cc8790e4d07a94d6c736f7ae78cc5e3e3cf025ce06a09252bef97fe92e94cbd107b
            1844d1a7c690d88bff9e9336f8f58e0bd5ee384de9c7ffbb149a6fcd87c77288601d8843e28e0c7a60149d02ebc57b18
            3c39888d98b61cd8ad48135ddb8a1666743bb689f44c1a92d52017b6a8fa493eeb839dffb086a9a6c399b194a52f0e41
            64c96ff8a2a54337de24350a866b5fe4195257778e72511221778f1eae5fa93ed3532f696b9b0767aded85f62ea31102
            7c7f5fc4182dcd2864b1c26bd6dcf72ebdedf70471327be0ea1c2ae53e46489c6dbefa512a78fdd7be0ad3ada16a7f7b
            1ece49817b44868a2cc234bfdba556c32cc92ec2c5e8a5d206f2e4ee372d41681e67d1b7e7b0061870c57f600fafca85
            f98aed8ce4ba76bba961f9ed56e563220d3ced853b6b28e7527da0e0912bc932a23c8bab811429bbb4d49b2770bcda44
            abb932b11c0a5866409fce39fed2b459c86c8f6e1ab0aefc5879503f4b21a49b4b2de6760c9b6aaf041144a656a26af3
            9f4578e1d482ddc1360ef751d9784b860ec373d415360fe99f32e126a2ac1243430e8bed1bc90b19b3d219c2712edcf8
            1c44b4331f6421088e662b695e1fd8fa5091f616ab60af70f159b63368f1ac60d77b279ed47ef7f24ec2044bb6c2bc76
            d933ecd568f7e663392afc1d335abac6c03670adf87747dde90052f5cd45f7d30f43a4dc3c500ceb658fce235c171240
            baca1b5a14733d774b9416c540f53eb83481afc98344b12a4309e6222b08d978430467497010314c6f6b8caf65361c21
            6106395275a67d7500dbc120f7918c6f8db7aa63fa965b4a22c70dc88f727d768ce2bfc7597fd470184e1c59a6b2e120
            4cc8c3d052c594d5771e0ccc8cfb191f47038b1c0672f07caf4747562d3d76a9816fb1def1391cf0f05fcdbf2a0eb6c2
            1ac24b26e74ee403133e80a79313ddb02c1fa386c6dd1d420195343e3a104aff6d60887f7304fa9e3bb59bb55f820dd8
            5b1445c54e9a38dc1c7f3b88eb36a9f48d13455e51c934825ff3cd8bedb2b5422344120399eef83a360b83440ebdd8ea
            6e01c95159e3735bb4408500caa785ca4049891c7331c4ea31ad9060ece768fd339e6904f88e27bad3b28845687be2cc
            9314f300fda56fe3ff2508e54c59123b068f86fe00213d5af8da1b1735423ed688f097c306dbc121b81f532fcaf872d9
            f80596642295d6e4bead478644081618ab903b39e9b5e7cc0b5f2742d8337b18d4ad4788db7443e946cafc1762a5da84
            070e8c2fd86d6c633f0b44ee234ba11b9e1440c94a08d0437015279690405353059020fd2f58f15dab18754177244adf
            b81ceab79c7840bf3884a3d364afc8c453a425fd8c5378eaa7445f8c6256bfbd03a66c53e8cf27e2c52f14ef3294afe7
            9cda408f5dff933ca0211a78a4e3be3d9a932558ed71ed19bbb57f87937fa3d4a78128491ff096a261045bdd186325c4
            2caa8c7564195a4d2499a1c17d21a52d1aacd221d9c8a1866963a20390f2fd43dcf56b308a1c01c38091fd3e04c12b69
            5de497d48bcc268d50cb0bed793b8e6937e8d533afd568521f1c9377a3804d38e785674d7ce868d289938e33dda6edc7
            6d25b15fcb38852b7803cfe62f08d9fbd070957c4e6f134973964c9dc009985c8501e7d8f72e7ec285d5289fdd07f64d
            62acaa9737b039efa7a9d1d175577c6bcf9dddcf692877af38e75263bebe2453155be61f0723c274388a532abe29dd70
            23e327085f4c9dda41839b7b3357ab9d
        """,
        message = "496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465",
        signature = """
            54fe9dafd587e2a178e6cd11f9031ddc7b42b3e87019230544851f23fcd5a8b0de21f8cc0af48f57cb41dfb284605157
            d7fcccc8e7d64dd7a833af9fef90620fc7d0f4f669ab606588e1435b8cf49dd08b8cfc00573133614768a97f310f24df
            98a85b8ea73ccbc59c6b9b55eb25453284dd7be7093e5625910359a89690e136f32a63660353a080d7d615e77bd4ade9
            13b2052130ac65ad326c215745e0117903176550fbd4981858c0b3e3ba1afaa02a70c471e54d6891afaff0aa8f7f5419
            c66b22cd63c218a229db086178cf1154a366d7a5167dad6e4f01e0919e5fca23b95cdf56f6d231d3d372d34d23accf3e
            5da563c7c8bcd240eb9bf003e4548264066de46b4552f2940d16cd9ed330ba06143000582b2380be3bf8993877ad9936
            9346d7d97f86599331dd54af450232a56b8f07c09a9f099d50cce5ce37d55637101136833e0ee598664247a37e1ff487
            cd208db077a5c2e68294a2452dce908410b03b5375613f83f02b9a95e289ddbdf4c2106777f957f01a64eea3049417c6
            ae8187d8620c6b46128b1fdaf973c65ea6d3a28915636d35cb3af0c12092237872dfab544b27920f22c2ad52ad27e889
            88a35192a4c1a329da47fafad8584d8439ea1608eb111c4ea8a48b226fc876d71d8127f9580746b0c66a27a21cc482d9
            95a05a3ec53894d3e314d659335dc8dcbe2a96ea1f5f60eddf34e7be0093ca6d65028e7ba1009601e5d4ce4e706bde3e
            e65cef468c9fb559f5c3b31de9f675e7a84c227783135402e38fabc52e0696ad5f9fe09560a6112bdb0138f09032fb0c
            62f949ed80c7b2c3c17dd903fe411ec7f7743cf3e96b4b217fe1f73dd1a0ecff368c806b4a74311c5b9826db3304932a
            818c48be868e3439881a03b2e822849dc6d8827cc8f6f0ebb130573f582ad8e5023f19b5b1769fceedc5988d85979ff0
            9b7f850588c39c45fb8bfcb3efa3579894337ba1f442453aa94b676969258ba9194a65f3ce695f36a82ade229892409d
            61bd626fd355f71d919ad544964d2fca236a1f3682e4a86d58b208be5976370f165b1f4658cbb4dbb98acb13c5657a20
            07a33dca0e599bdbbf2374c69e0ffaa93023c74063300145b14ead39d83d727763a5294cfa1fba30771fa7b54075c2ca
            aec4e3b69b87493aa5fd663acfa975fb4806e1ff9e2f91463b7bb3a98726358dee98f4ce4d7970011f56b3df25d2d04e
            8587177c08902e242fe49097629772b9be3027f7b95eec441e5ec1e87fef0e55889d82959f00f707699b73f22df1419e
            b64fd8eb25df35e4b1affbec3ca1a39904149b63063da1398b6bb6cc7f0a49046a3f407e2231a592cae29a59e5983c10
            fef4d523592233ff9f0b00fd474ed0566ce92ea846852668dbc26cbd144b3c0d7b0116321ec67e92052aecaee23688cc
            75e2e0da580fa10c63ba71797f72d4d4af79183acbcf873c5cc6567e875e4d1f019386da4d2824395f30ce03b2212a01
            f96cceedeb7943c8f505cfc7d5cec8b3267ad9f2bfd5b1b5349a97d01cd874def3ab6f0fb7f9665ee01a11dc52813dce
            7e50fd99e67f33a857462522ac2dc05cdfe4a174120a299be8b1969dc2c162aedfef82b1c14da3fd20e46d73f59c3c57
            0304976e709fc35252c121a882a0f4e9064258e750580eaf1c89d50ff65f24481ffa6d4f7943d77287c06633f80261a7
            40becdc02d8c2ba8306194b25ea6cf481e50a5fe49375ee4c4af9354f655150fef8f245f48c5a3b89cd183acb9c3cc97
            44ed1840fbb4dca8c205fe9f024f0d0c2f596180556a101ea2a85401e77ad2af48469d879c383c84bd3817fa38f79ea0
            6a9ce5c18a52c60097c898f7c5eeea2978e056d768b4f7434ef39f927b078508d2fafc8c8beffbd2383c1f646ffb7cf0
            d2439af92af93b8aece235c281e1dad4b1ad311aadd5cfbdf92839765dac305d00c2343a397e47ccbc4358dd10df32a6
            852645e5df78a5ba27929c1ce13f1da98501789faacd9cff35e5e9d9d10f935eac8a3671fcff0c879ce0e38a8c814232
            54c9dc6c97ff8519d8603680f76ea24fb950736a58766fa1677378b9c576413c432f7921f2d0b04221283cac9fe2a8d5
            6dbe19623cf5f98d0a35588f3632fd8a373ac413ae1fc086faf7397942f3beacaf702e68cad2c7d4a999a569fcdb1d6d
            0ae71487d3fbadbde524ba81223355ea7ffad073d506eb6a06e555f8defaab60ace9464dc14b9056e4d065d70c58d1b4
            8ef341685da4e84b19fb692daaad8a466a5ae3a2bb3e45e393eb496a99613e005a223347ec6c7bb7b0f18f747436ed0b
            1e84daff9c753931f667e9582b5718bbab83b85f1dc741b0d8453efada3ce1dc0f7c4b0ccf889edd31519be5d40f9f80
            80f5c2fd33f93763e9be7ac3217e0ebb0b8b06b08c264f404002db1d87bcec0e89fe49d6ddb8f1ff5e0624ecfc0f9a1c
            30dc0e53facbba75b2debf8dfcee77dde2e2f34d7d54b7ec7e534f0bf1860af26ae6e1508dc827481bbcbfd72ede7cc2
            fc8d95ef34822fe5196ae82b78ed4adfabbb957c75fc952c635c77918c61a87dd7ef7913b493893257c725577aeb5a34
            b69d4ca68dc39b243caf3e8df6eedb7bd8e42cb3bfbb90245a23ea1be08206a319a5db369fb630dd06a80a52451ea17e
            a9fb0eaf645a93ffae031ff2142179e6824bbdae1433b9f1bb53b9960a571ebf62bd14dc46d026049c193564cfd090c1
            69bd719cc52f8eb62698167ae93b23278d1a17a304247b8fc9c641675ed7ed46a1cf0f0fef867fb68e8b0ec172038679
            7999d5465399bb9e677e089d29a8120cff891ce51d472c67d7378eb87cb48f9f5a768aad3a20917f9fc878c07606d736
            40676390038fd264ef96cab5f064e79d0b3668c15296af171eff1b959c5c89d7455d63b2aee3434d15fad435e2b3a898
            30f9a82bf46aefc2336dba741cca67e98b663d26105c1eb78038a9540c91290b1c007f2498bed13ea11f9f98c782515d
            ec3e53c17e22287af50484fed5926473a01cd0478c2d425fe95117d1e280b10952fb937d727d541379624dfae9306f1c
            d551bcfd62ac9bf3d4ccc01e25735ecbc57cca30878bc8f5339566fc833dd13b8ff2d1fd14020989be4ca809588bff40
            2e7aea7debc906fd126c9bc8948a847bd4e2d87e5a7341b82f275168e93383ef121087be4e9ac523c266cd17219d4524
            74cb0e1c80c9b8b7315117ea2af5d73ea03fbd6ffdc722f0d6b69bad45981c17e829357eef64617df60a498c9d798e25
            a5a89c9b07e3b7cee5a147d3b43d62e9a991ccf6d89a3f056f46736565cf2e8d27393d485c5f696c7d9d9eb1c8d2d4ee
            040b10132839434a546074858e9ea6a9acd6e3fe292d44494c577eb3c2c4d2e3e9f3072163686d6e90b4cfd3e1e2e9fa
            0000000000000000000000000000000010243240
        """,
        isValid = false,
    ),
    // invalid: InvalidHintsEncoding (invalid: hint limit goes backwards (limit < idx))
    WycheproofSignature(
        name = "mldsa_44_verify tcId 137",
        algorithm = SignatureAlgorithm.ML_DSA_44,
        publicKey = """
            ba71f9f64e11baeb58fa9c6fbb6e14e61f18643dab495b47539a9166ca0198131c44f826bbd56e34e55db5e5e2d73348
            5e39ea260fc6000c5ea4ba80d3455cde53b46f34482aedfd5450fc2e1ba4f25d15f9c144242fb39bb52287189030c504
            98e1717b7c758b190a6748ea9aa3f7acaaf2c7cb526ed717c9f79aeb84214fa5cd8ded92a0c3fa1558810f12c7050a36
            7708d196cd24e5af974904aed8e4ce8872e8696b0b7bca50e452cd7d30ea9a4adac0311d672c6bde8496240b07431463
            708895cd9bafc31632d7397649388fdafcbf7d305a3de9a495eca7433a8f83ba0f0b25c413c6e39c96eb7d691b34d37c
            e37f1eead1cf217e25ef34eecf3f7c60f84b8edfdde8405d4f832576c61ef98e0a2f28da187700953924f686b9461470
            5bcf53d33fedd4348edddbdf28b5065e1f20775043e85cf931f829179363a1a7e7404a838ec00086b0976386fe637c98
            244757e3f769ddd4467471bfad670f9a05f8246ee50a7b1eaf87fc4069c3ae2aa2033258117792f0bcd49e083fd1bc74
            96abff29cc94e4868b21214ed316525399a610fbdd4a80e7c80715f29578e2a84bb40bdddbd9f47a11b6e7da118a1b65
            8d359e8aef55eb46b5376b5b655979984a922beebfc59bcd600d5309dccd72dbf0787db8ba757b537c1eafd5c0f50ea4
            bc9583549e2829a42c28cac248c96d78124c47159b18aedd754aba17b19d430fb78f633ea9d26f54a9bd50f8d8f6b735
            94f828976e7ea09c53bbb9f11a56c9507fb89b9a5ebc037a37267a95f85b8d64ca97192b10a66f417b3f61fe9ca57130
            a48fd925eae2ab5502d571c8a51903c1d398f4c1f76a7e11743976afdbc697f23094a3cd761ff9685de32e09fb3c28ad
            d453490300bc7c89dc01780096071722945775f264e1b0623bcf4619c712c838761205d87691b75ef360196cbb9e9b92
            a0d4c4ed62326e5024d77510b8ee2c7426cc22eae209dc9f13bde6bf08f5e7181bd3b459450b451a51539a715c21d67d
            d330eb5970db00d9edbfb2822b036fa13bafeb86d8dc78866e3f8d43e53d78cca5595a6faf886b5dc112f1cf4adcfa87
            5800d90b48883af97316fe1506873fc157e570eacbfd222868d14234101966afb6bf9940829253a953ada89fc756b6a8
            49f70acb9838e69faa50bba75e3e89c2adb57e86d088ab9b04a28e670709172243ec5e0008a5ceaf3f8722f487302596
            ffd755ad1b82a49c34b3469515b46aa290cd86ee38ea7a9be3f103610335b531cca333ddfe32b14510f4b07ef95fc668
            4e8c454a92c10dbb5d59c7a7c63fb305fe881967d99e669eb632840582560bb403431d40f75a4954908482278292821f
            4ea91e42e78fa48caee3c836146dcfd738d117e92e9a15137d28e8e6a4b4622650cb413504cb3a335d44beec5746c1c2
            94b1e8cb99cb608d928f8ce3563632c521f23d13c61a8f61c01df8c96c7360db4f3c68aa5d2fdd342a62ff3459c11638
            9421ab43e8584c45882b50e6e4e96db6f0b8fde890d5dbfadcd88690b449e64240ddb2023747f308363e301aa7775716
            9fc6150628d5920b5aa1ab1c8cbf44cb00e025d7879d72b479e3af5311c785725590da9c89b9fc3b8450769554eb44d2
            03eba2bbaef9cad2237011c2ea44eff00f299a48ffe28ca93ddf85f76608242ef8d6cc24610a1e2078fcac4f9385c314
            905ecaa82e553916d94d1a7c1ec652aa08897083daa2ebb1775fbc471ae27777d7904ea9f1b92bcac3d8a3158426087b
            645b1108f0d65fec93789c053743ca14fd63d05e98b652df2b9c2ff9ce05f1940703ffb273f80e0e2732eca9960d981b
            4cfd3b7bb8045b3c3830546b9dd8db0d
        """,
        message = "00000000001f602c",
        signature = """
            13ee12f41fde908f847dbb54c4f2758be7f21f3cc4b56e9b212820e73fc91ac1d4a8d25b2ec9438c01ffa9bfa1c11343
            524e58225f40d01ba64d0c7c9510a3aef92e479e34f0292bcfa553bcef41ef5b193c1d02a80135e91df987818cbebadb
            812376a1d5b1bdc79d16ef11eac0bf75d712fc486030ecff023c24e92889e3a8adb2fd06444c48af65333f9a1ceb0cf3
            0e59b68661edad8bac14454190bb721a8a73fd306576aab861a96d70b26c9940aeba708d4e0f18a81989fa3c4e21af01
            db75b0d6c8622ce62d02c83db6633b1593c3bff4a9fdb9501982765e4170e480de31579bdee481236729da5e9d3a4bc6
            d93457392f679bde09a29e892d79b5e490788646ad253c905ca3f498685aa20cc0a01a5fc575d717d8269bff1b1100ce
            5c55c4ab65a0dcebc509cfe1639fa378cefa53d0fca5c26ef264baa04bbd57023b7c59e96348ae02f2a6dab1b4837c6e
            f9d0a1e8c211e498f87a7922dc0640300d3d35d55849ec55199c7b9677ac35e879d6135af0bd71a7fc4fa29e300ec712
            8fb620a27d83a51f625308bdc9f0cd2c0dc2a0cd3991d4466dee3fc305439a61219f92786149d536670405821df41fb4
            c589399ea5c99da894fa2689673b76262b0a5afe9c74c8a1673f78b1defa7c69291ef46a34d2e7a17f92be9b07c83148
            bac57256df1e2c5847ce722d4431ef8a4877d348a16d423159dc35d51bed961d38e7f1b5fb5f463c8ded13efbbc7462a
            550d985bbe051b3cd7caf4e5fedebac8739e10a73888e1c65b24fb6ce4699a2fe412e6d9e6ad113fdf60affad9771c42
            bb35b5b57bbfb832f0dc7deef993437429b6fdd8a7bd271e8078e1df34850a37a2867cdb65fb3c42c36c7c4b50ee3cdd
            6ebbf799872123e5dc0e383227911be8cda6c1dbab502c586e721004b97fc19f85edeee6c6358549b1faf03ce769b411
            ff28cba50001ea66cfd678ca40e31afc7d94d6e21a4281c86d89cab4fe2d354f1047e6070341febc6d54a9ac140a6ed9
            a3034f9be76a7dbe70a197bc1b192b06c4081bc7869f21db7fdc9e87499a6e24b8081a755378007d3c3606441825ac13
            9255fd101808ff9776ef132511c1ad5b2acacd965850197e0c675eb6eaf98c7323929e7f93ad8e8bbfdb72cffe71a39c
            684c1479b92560e751344402b283775d4eeaf5aebdd37f87c6b79fce733e496d404f26cc6d81c1112449a9984d7d1f67
            e816462d3cc91767f640b8d16cc78246efe9f44565a44b09db454cff38e109fd5202a21bb74884ee496c718185e61e5f
            77951a71aa7823447785e629b5bc3d34f54baa58b9d3436cb593cba8dd4c5cc269d40dcc1aa94b745f1de778da3d7c8e
            db91cf3e7125bfea488fbd5aa686e07f97a557f93cdf12e37e42bcffc60b958454477f119d31d44c087e33efff3a3b93
            9ef6029b6781a5be96f5b78fa8afc7592dae4b0baaa13f7d24794fdf170b36b09f4f1fa763d13864fdd75801dd9fbeb0
            d7dfc0deb1cf7e5001f7b761d74559b3f873999681a55ecb05d525af125f897c76979d58324e0af70323cd4b2ba2540e
            41950af5f9943bb976c4b52ad7193159579ef479e0e22a5c78f8a5edc7baeb2d8df73570ee117768c8063f272889d9bb
            897e4961c4bbc064b50d74e67d21615916d81680196bf5fb41a9077ec0212eac25a99417c5336a4d7e5e094d59bb873e
            bfd5b995f2e730b1e9e0504f4e8e7fe806f2b0a665c29fc74086ea0e5c5ed7a3b378b898ad632ffd56518f81c1f10421
            a5405070130229714e581c03e3a0d47ed81f24987f75d2bba0fa127ec652de498924fefb5fddc7256da412ef7ec552b7
            dd6d93104d63181be58fe46ecab5cdb986c1a5c721865de9f19fb71ececfa0e7f3a1644cd415f09ee56c697643bb7c79
            e569612c8aa00979edc236d5fd5570258d54000236cca1539df4364f6032a73f0250d4e4e2901ccbccaddabff2f9dceb
            8ea7b0a033c6b0b8c008247d6411bdc404e5d17cf7f3125a6b43fd9da9243eba6d3d1dfe4ae4f03f6475d2f6d2ca04b1
            2a34ca68df3d6daf80694dff09debaf2a57eb7d665c0698f92e12f664be77c1ee38aa701d14ec718a261da1fe930c4df
            80cd8ca9b6692e4d349e5f5df7502c3944d66f27c549f964dedf0db9370ddd9efa3ef87ed17e180c5aa74fa498d83907
            e9c938fcd607e71ba8bc9845e16998f7c18fb64023012e9853f4534acd3aaad7d63f95a4ac6276256cf5952c3bfb36d1
            6579f7030f6945f66758be366b20f1c6ebf2639db0ee618d43492c3e74b78646296941775fe625e26328b8ca99d6864d
            74a1c978f516e2a7adfcec57b9ce22181420783390118a3c55b30976fbe837b27cc412aedb365adcc61a1d6b63d8e1fc
            96750e53d7bc8a779428198f5236d0900bef6f6fcad6c2fdb7086a051fc9f944cf979df6e99a2da4de4f287e04e82e40
            2fb7936ffb92679dc098e1fc1e4faafd01e9cb19578f30e1dc26f1b2559d995e8d5d1d1cddca20b0726629a74323db31
            b873c1fc46481a9dd1b263f38dc4ac622477f099619cdfecf94673a49e465c7b1955568c8dcc31b0c914dcba5ccd37b3
            aecdb1438638a090c9e2d82d4558bb35c94b647473265bcfa50d0a8cf72f295aaecdaf4dc86bf7d76213284b81176dc7
            c87388649e4a67806f81b4bdaa77839139ad5546e7bee2c05b5bcb5ffc2e53a2108d733c3a48a876841ec48171a95cbe
            3ddfad7ebf3855697368404a91a1550d9a043765dfc8f474eafc3ecae6a2d754c62d39beeb8fd53ae321684f45295035
            3b960034509c8c3ed6be7b68029b2d2aa3bb24a4846bf1f6b4c5ef3746a16a52e28188c18dc354e457cd89bb198199a8
            1d1be7f74596662198ef2cbc8cf77265e2934082a19c538d1313651e542a81369bd6d31d4b6fe3637f76c34e2ae0c601
            307fc05902facb8099839de5ba72802c9a31834d67917253b540a19e2e12ed41c6aaa94783f1b4b2c8024ae1981814dc
            9bdf9413840f9a913ad9b25ffd4c51fa3e6400d1933c6d55cce08c6040eaca764a9c1624d39e1e1915c26ef4acb737a6
            e4cef9c6d49b0851e588a94a85bd389747b0aec5f8640f93c3f5715a4482e2123146c31c771a18874132ba4312ae8988
            7f5de6e5c2a0e9c08960e7f6a88a2100d7da614bd504d65d779db1107a1db686924925d11b7178c2e48a3648cc8fc7a2
            1a2bddb0c4d5bfb29dfe3ba4a96bc877c204842645bc6ea38063eb02e7646cad5f6c754cfe825f1c830ec5b06ccf6c5a
            9f2befc655d8696307c6592225f0b590ea64264cc5a506250998a077b64d53d7030509306186acbcbef4f50d2a648395
            9ca0a6adc2d0e81117233e494e5d656e7c83b0b1db000000000000000000000000000000000000000000000000000000
            000000000000000000000000000000000b170025
        """,
        isValid = false,
    ),
    // invalid: InfinityNormViolation, BoundaryCondition (index 0 is exactly gamma1 - tau*eta)
    WycheproofSignature(
        name = "mldsa_65_verify tcId 138",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        publicKey = """
            f5408337d0fee65c28851226a5fa81b58464632c78e2a9bef70d330f2e3a5f74d9cf676aedd1067c91a5dd5d4edc46f8
            68a93ffec9f44e254e44f682a153aeadf228e8db7c5fcfed30cc3408e261ab896876bee56660d2a7c1d7eac20c575425
            5206a178f7156295065ce7876f90c48f44bc37f3a00e32eefd3a4bb1e298fe283d106eaef92a33a594253a2a0790976a
            1d04636f8672d28c06c852ea8bb43b84bff512996e7616963d5b9a2906466a152c7ea9be178be35405683b44367af85d
            2daad87630c1e21ba5490154f0141780f5ed0407cb0b975dd56d5930f9b26413b843b83f3693304b0038bd3e4bb39886
            8060ea18c9c67099376470a50deb052e4056743fbcdf0341b192663bd1c21ba3b3d5666e0d0e29c4e1ed0759ab0bd9d1
            d355011b94e0ff0c049b03ddb7138640667144fcacd7265f55a07e5387f1abd30c037cf14d436aa855f827049215440d
            8007f61460500d943f57ffb6bfee6fedd2fcec52882d7d8da1aab29e892c8beac3df3234b4a7d2eca3a45c6623c52bbd
            d07c1c94314b706988a52029f8f8b06e874b741d72926652c78c6ace2cfd8864eadb2e4b39cafe6e03e4edbafa2747db
            9bc42f92af8b031e3e380846b1bfd15ade88c285d6a6fffe91eafc8b17de6cbc68575f323cc09fc20e49e8efd76f9568
            bec486b78df4245428d8d0d5f53873e11de65fda4c770b521a8c67f5c51d48cc26358954514447881fd9a42e5891dac7
            e1db5249d7861b322111e5fb929bee9ff5e9d5a2667ba93e63fc03040d2e82648f89e89dec1d1d2dfb9efeceb7940f7d
            cbebeb5a239cc1c54d8f7d52cba220d0634e15df46a58280bc5a48840bd39274cfde150f9ad9a40f6398d715350925f0
            e0501944409f32331a362bdaaafb3d8ce71c964332d6afb7e684f99951246d88081c86744ae68133f22c53a4b5ae258f
            230a98491d2d43a79a6d0f4d54a3b62013965ac7c82d0507125a38a0277f81cbc1d46cef2a131c6f51b88ec0baae0c82
            a6a0e72831cb06f9116cff5111d597e01057d32805a008f52c9aec3311139bfb35982789ff83bdd0c31e9f1080e8ed8e
            b99fde66bafb29e3357389fe3785b60c78e229ef073e1b65e34d848bd4d8a4f251551e2d38d2546afbc205d3c6dab34d
            2b962b1afb44f1d22fc10c6744fcd6b636afd3cb414b16c2e0d708fe9f51ff19120bde693b028b6d1e6dbe37b4b8b3bc
            7c6f7a842701603869d3ded572500f085502efc8d3cc62b30e5cdbcb5e86d9c0d42973bf755df539cc0aea58f9148386
            db67bd2bf70cd12ccd96d5c66fb271416b772465228dc44b079178f9b766370b66a79b871faca246ca6f8f63be9f0668
            297ac446cad5cf4a83318b1b00ecbd283f0eecee60a9a37a27abdbdbe382e307970002837dfc0bd3934ebd008918fd4b
            d383c02c9d37f694996e989a49075767ebc4a2981ef5275455e026cb0bd70946cdd1fadaf251381d324f9efbb860d1b2
            80c29685bab97d010676273b45cca12ac3966aae342c84e2357eccf252577743b8787967b40b07ef2d3d9e6c1a3bcb05
            9cba0fdb7f0d4f815c242b8e14acd3375e608e9230ba3cf8718f43882a3e1e661a2bbe81830d34741f33473e263b3790
            abe67acf29f5df44865b2ffbc96975fd62738a64112deda5a2534fb0a23b3b3024df986391badf9041c593c313a7ca1e
            1fcffcb65b07b9a99337b4a4acf616cbe1553eb9541f38aa6247342905995233a28172ca13396b2a9662970120f82b92
            a213f43de7a232ccca3268265c9ce042d50915430a6c455f32277da42f9962fb9163b623231ebc080fa7b8e9f9021fcf
            85b98f9c483e4d2226b9326a5bcb2e7449ef029ae142d3a0f0c28bd4f7e9c51a12e1336f24dfacbc3f808a8f7dd68302
            7bc948763b808fb0037394b8b41bc9b2ec7887e67584e03d11b15ca203b2bcb43f8881638c4e4eee7f846d09c7f89b77
            39df22b2c3acc235032ba8f7ae27b5b9d25733143e80a4cdde6770719c1e66ec2ce683612233e88fafff84c0745a98aa
            1254c8219c6c556348c2b5d1beeb61532d6bf7bde153271dc647460beb65fe0055b33fd6480dcbb9d7d471952cfa5be2
            60c39721a8c5c89b9e966ae2dc9036451ec9f2c49433b2225e13f23e20c2bfba81a7b3a555883449238f7d48213e9f10
            ce19e76f1bdcfc73ee5524bd7d8be0a4b46784e238233c04fb99383ec7726f9717e1179dd14fba9ad6c2ebd1699f0ab0
            e57e6cad23875b029e89cfda06f51266ecd2eed4edafb51e82f2a506d57ba74da611774ca5fa2fff4a976519de425885
            e7d09219cf815b1767d4fc5a72c18918991a285086a6a766614a4d245387da50f28dd778fb33ab88c0918feba3768c55
            bb1f07aec33cfeed33d6faa4d34fd7227b365533c1e67dbc89f0b20195cf1cbd480d333ade1c9bb28308085b72ced430
            268c1492a27050c43668adc9cf8b8509447cfcd3c8f8d8eb554f704101786aa9ebca86991d250776a37a1f56fbf7d08e
            591f978da49c3870625879f70e2418aec5cba32fa8c346fa9038baebc35ad0068a4d03537aee14c2e71570a87490377f
            a8dd66f995aa044a522f0c7025a7ab2dd5ad30a64268dc112b7f9fa156df64d631f55f1d6edc55cec570a9c7372e29e0
            2c8d4867bae249431dcf6ed2794a0183f0f7501201feca4a81d334c642fc8d38e9a90fa77429665e09e214797dfa455f
            f47c4f219d3a2cb0176bc2236455123c1c5da714ad29d580fb194f87173a18dc
        """,
        message = "496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465",
        signature = """
            17198d5817aa13eafa93344d5497c6ab86cf34f230c838d37408c903de62d4f10d91372fc79b5abe01a0431d523389d3
            c40070e2821b1f0e30d6ce7b01e8954ce7a529684d32975841d6e0e7901b6aa915d3c78b9b17ca2e639de8733afd0e54
            2f8980007ec0a23d307d17ee5dced7c4be180df3d5d75352b9abce7a1e2c367b9d22c65e22ee7a66b412b8f1c7609728
            cafa6fcc3e65565a028720027e2f49abbad19aa5540ceb2e8ba310300b41334bc082c422211397b1b4c78ac7a36bb16a
            ad2300df9dc6d8adc50dea91abee764fd39288696a8d6332fa369b36cf76c0d4c41658e90364c097c524ca820bbf43b9
            46e9d5d8fad275bb17254d600eb47990c74cada004fadbfdebc2d1110feefa1b01375bf74d66b6e0e566e11bca4e8640
            c675da3c3299636f674ed74b5647e15519884149c03d11b9edb208c0e6c9de35635d0aa339623f9c361ed70cb96753b3
            058f96c734eac4d32130844dd0a2b771f3c757a981f744ad597bf4bf92fb2e939b7c44ea9cdf0beadfc63b30a1943fa6
            2f2c75c9ec3dc4d9f35ee11b91ef12b215b477e889c5da83a2633964a81438df8094d40253ba85d2949fee741b0dfafc
            ec4fa51d5a180e8d2a9001114a2e2b61a4e446f5df1b2145551cbbec34e741d047e9a7a2dea6677c88de8399603e8eaf
            00bf3364636b15a8e908a3a86e602f2c0193a8f15c78fc33a73f74ff29f3db182497d8fcdf1cdb3e80212a374f8e6be0
            6c5a984bc8919209090468f0aa891097c510e10193da931644990756165123d815cb8f986fac3b1a47699252ccb3f454
            914fb0bb1ff8860415ccfd1803a0cd11a873d89f113a3d688b6d385ca66c641c039afc090fbef8486acf5c8b97a13f37
            e5597b072dea1f1368d43544847ceab22d7574bfd7931f63ed85341ca892693d229742ac14ab196971b7798819a800f8
            1fd8a8f9a68e82d0055d93166c22328be773dd466d9f3f77ee1f621e1899f3c584c643bcd2c4eb6b90523f28f72c4090
            7abefee15a52f766c78288d3d052bc2cfecab08e7d32e76411f2ef30bc28298be7ecdcfb11368ab4523655f5ef5a6742
            7b063dd66491f1d7e8a6e3427665f812d79742e339e2cd2e8dfc02361d2173a8b223cdd533f8e125b680ea1af8567c68
            6deeeb0c342acf569229f19b39bb3994ffc332d35140e1ec7758d01fa87895d3aac9d1699416e63e166988e610d2bfe4
            f97dd78a419db14e21966e133b65701438ec15e590084162419397006429988c54269727d3b381426e14a47cde67fe0d
            d6aa9c21d387df2b3f19b8823e5c9fe036b9f21cc1e09cb3ddc84d4e36a7723c400520ef68c35b5126ce1ac8651e2815
            32d1c7afb6f89e5bc164bc32ccef5c8ff1cbda8b6eb55d746fbe3f5399848cf34838bd9974bf178bd5b1381a6d1097e7
            30c0a6a56c1d0769a74e297204f281c8510dc4fadb19b49dd166340521a0a0db663dfed4835c57cbc472b8913c9a0e23
            02a238f767c2ad9ea9a6b4fcab9eef823fc3badbd2659279c56429d305a6807467869849cef6b3e22f666be5d39adf00
            23f72323e91a8c978dee4640fa62cdd144db434d7b33b0d12afa2285aefc6440472f0ea68f43351713c173dd0abc4766
            92740ea14906f0a9439b5b5d364354ed9c5ac749317d2c6d087deba65b91ca866597a87f0fca6316866f8e267009c885
            348928e5c3f13f58e568c30a5f12d8904e614a5bf53df2ec93c43e55a1b2cf3c4c85e1031178087b51acb87146a8c8b1
            f9623b3ddc1a9dca19e7463f76c6f3df58219054d55723f93673ad05ccfb3fc9eef77c58aa823adfad492375c4aef6a2
            662987d46d1e83849b19def8ccce3b85d25bd71e45d9acab83b033c255aa7daa521d4bdf1d00253455a859d83354c48c
            99564681d1a97ab6142e2bbfed826ce6b6fc772685ed83eb57439dafcb9bedbc54204f797554d7809860cc43ebdc9046
            724e1f73b94522c86e4ce7c27b151669f518c993f1245da1a2584b5a12e1ab96a1f76c3e0a84c578a05790f4dda582a9
            48e638360dd8bdfdd63bd003da67cd52d68c853bd63b114db644bde9b34bc8436c2a57535dced0cb9b57adf53009be4a
            5860a9428f5c4fa61b923abac9494c1eda6859dcb1eef685f01e5f8c71d4178367dcb50b2475cc7a2e24df9e644bb037
            9f42df5771dccccae53fbaa4f1496cfda6235972660d119556cbb4e0dd19b967af33bae70e5057cd7c944a5db8d73319
            157e260f3099a2c5eb8e799db578bad1de6deb4db7d36ffbad96889c11288f21d389204cb42632ce8e605d2f6d371f2d
            1812e291fa79615ded4323f14d589b449cd32a8ae67a8ab53e2b6513e8fd88cbcad9d9cf604aabb1a53b7900c224da57
            56e9b875e86ed3e2e11b50078978c99a5509c7dd8644616e0e10d502b0e2b726e6a5410b88b0cbd9ea97b23ac8a83100
            dc26dccd75a0a96f0939ed9826f00f1affe39d91a03728fafd249b4dac3093d9230a468f1b108660809f21233aec363b
            63274e40e503ae70b265b2ee1c45204e78730f91ae769bcae39ecf4b3251b78b7100b2c1deb3fd416b8fc2403a3b1ac3
            c1381620e59e992b887bfbcfe88b6e2a77f192f64b756bca3899e56264f13397cc798d96785e311577b9b0b931e59447
            42c2d987931c9b16f216f36ef0284e048c77e73935c39d53021497cd2d31bc23824d1e4c26f4b56ca87f4b261540db60
            fe8a5d86a6eadde9c4b094714ad8705b11c84fa6d309176ab05bc7859d1181b16c75966e94c5e93559ffe59afc1ea419
            8d2075228ba2e4fd987dde74203868f859de5de279a6e05fb49f42700aa220254d53ee5cd9aa9c73bc4967f7dc1351dc
            b511f64ec49737fc0c45ac02ba839eec3b070b276e5861a597c72218c56c77d98b7dc1a0aef2353c6016437cc7c94bcd
            8d8941f71102ea6a85d09e27e78fd4f23a328315d16baa101d24c7aca50cba8cd90532c67e5aea4f697d5cf3447e781f
            49e0fcd09b21b8d7b7b928712cd34880896c3db761e925e4c3f5a9037117fac65bb69aff720eb8fe41cb5be736585266
            4375207e542ca9300932821346b01a8c5ae4c49efe5af78e17491c9504a9c84a54ac1d2e98e0024631d4907650a48c0d
            1771883dd19e89c908af6b64afff17fa425548dbf934c5d0824b46324d46f8d6c3796e56220eab07f5e6b9357bb11c22
            23a431b93851a0137f06b946c854dbac82f99a07cc76409d033111165d89d55939edfc4da034e1545904b908871c07e5
            68d944c856415422d2f1d15aa1cfc8037e2d23db3169a534097bdd2a1afe02ac55d347453b2a6ef6cc1c6640b8f0a27c
            50f52e42c99fd6ec0a0c8d0e035ac80da501675f16ad77c48d0ab101c40de18bff1cd86620f3b914cf95c50aeaf0daad
            0b39f2a9ce93df04e5652c829b6c4ec17e3074f4db651d66989721015aa611406bfd225e1103cce5e01f67c10f4f3bb3
            669261e158b3e00d8498e6551fba6c2278fb73697bfda60727b6d578966a6dc154d0e26cffe47640a8ef3f06c4b0b15d
            b7dd810835789fc226654fa2d82c9cc4311c833f656fcd809cbf638425643c03c8deda9bf3d3ed39ed42b90d8200e472
            6bb6a4d8f9ca1345b8809e82f935d025b47ea08651e4562187ea6d66576bb58bc876de8d4cfec606e4c662e86ef9a761
            7ff092859a5223747661a8be911f8e48e34c391ba8756f3d7e808a425989ecb246f28530be3b133ce8211935a28bdd21
            89649c07a6bfb41189e7988533f9dfb76c80de5874fcef7e5c320df173b5b30bcf6d81dc87aaab76dfccbf3207bcbd7c
            3c5910fb3deb660fd5c425c26cca2b011f3b5d2a3b8277fa23338afc3241da05f6d8402bd85d685e55bf7ad8f9a26848
            86d6717fc995047fb4f34225bcc4883de6d0e8c53102367a53a858705ca8641a24138ab930345a2e0fb7c3fb43a7f795
            7888f31352a441f0bcc04f2a551f6e1a900da8dfd89ae10ba14e1df5aeebdd8ca6442128b6f94f1f6ed4117972d9bfb8
            265290585918b78934b0824e2935f43f5ec823ebc065f87589320dc0a009a97b24fcf02edc1d30aff80f55674c3f6d9e
            30048546bff91b94c61f5b39ece344f30e15937c0b538899761601ad1dc2a1461914dc70bcdaa9ef58342ef0526b097a
            36dfed9634967fcd60f4780b2303404b50d1b03529f19f851dee5f123544671b509f00efc454ee15c7337845f5d6e915
            cc1063d90a9d252274cfd23bd24bf7c23864177063b27775cb471f934cacbcaa4a79dcdc5d84ea4d7d19c2d650cc0365
            0ab45f87ca90d97a8b9d9824226544b532c897c57dedc3f7856b08b9ae7f485052094235ef5ad68e6631d5dd2bac7c86
            105d4d8a7d386f795b28513623dcbb93c1da8eb33a0c62cf883066f045697f447cbb5b6ea8aa92cbc1ade8dee32e5c10
            1cb2477acb92fc562285beb87bcdcef6cfbec6c1bf12c056ab07cf346898e29d8ab2b09a5f9da498abf1ee2dfba3a2c2
            002c7dbcd601543f27085c4b852c9a49ae67a4fe2cf18ffffb1eb51c16325ef627e0ead94f495fddfc8c9d6a3cd46430
            df3c3b1728612a25262dc10ca91eb4d02dadedf17614e5d0f807bd45d579e76528680b13505e9faac0c4c90b2c425659
            5b708ba6b9d56d87c7eff55ca6b5b7bfd0e40a0b1721304396c8d6000000000000000000000000020b161b222b
        """,
        isValid = false,
    ),
    // invalid: InvalidHintsEncoding (invalid: signature with ω+1 hints, encoded so the extra hint overlaps with limits[0])
    WycheproofSignature(
        name = "mldsa_65_verify tcId 160",
        algorithm = SignatureAlgorithm.ML_DSA_65,
        publicKey = """
            424b2f267e58d5b3b44d71acfc6a656bb26950d57c61db1c880bcfa1feab443f0942ab8bdbad7d708abbc356078f6d99
            a252271fe62c74091eb94afb9b9264c50a888e0dfed80cd5fb2cbd3667e60d539ebe44930219cd4faed15dbb3455a264
            802b9f49bce42ee7550feffdd4642a55ade693868a460cbec03f4fc99a4e30bccffa8a475e5395396674ebb81a949375
            87880f6dbd27bf1c4f5a9ee43cdd8b0e53b3b7fb49c73adfbc2d4f8c54303520c29bf97e26ee57db342d957c89393652
            2d0942b41d82ee3772a00570adfb545c1143922b0496f826a0a970064b36ddf534b5f8e1c1cd0b5565ea846b45431f06
            18143ece89777bb3f61179ad20295fe0a6e062ae6eecbc2ef38f2ac1a22dc93b7b126336223c55b61eb8c0795542bbb2
            dc65e722eadc6866ffa9683beb8a999ad7a83e5e6e016c2e4c35f6f7649ad3bd52ec67ec1c5c6e7b9972771218be9554
            bba7727f0b84c44b9b0a8bd831fcff2c9779ccd4ca30c6ad75b04983e41de893ee5f39ea7355180b709c7045c22d33a0
            83f6ae07a114746d1bfdccbee5b9043879bb5a2e120e2a4636283f4a1cd4924a2de6a4aa3d99ddd88f48aaa4e88bfd1e
            a769d82c10779f2ded796db542971ca289b76863ede5997b7e9ce183b43ccec278b10d92b87442ce0435bb1625171db5
            554b470239c50d2a0c3a41b2a38807db070b47bfb3e7d10f3cd979d69963c8d79f8029cc4a48eb04fcb3d708844febaa
            8b6ddff01ab64d59358e6505c4ec1d7cbb14ed2212df458ecefc03fe03037b1505a4c9444322f5f98dfa91a4cb8c4586
            0a2dadc7515350bb6d431e49a6bc8f5ba956e682b0e513321a97d1962602891c9078f62a8a9646a31387a6f096842648
            37899e0d8ec7d11c565901298b20b345081690eb4c562c1aa3a25bef06566cb34c79bc0b25e4095d6ba793e81311e41a
            3329152686f00d4897f84fc4edf4b26d545365785ead8d63aef64a87c0b91a2e5500383956cdf5f6e37cf9d5482d1c8e
            3a5be38f17259ac45c9fa1c4bd3bf177d312ee52a6da023c05722a8738274dda8d1b04e99831cf57c87282a256c565c2
            96d0524a063a3a41a48a83009978d98d8abf61af68e8013b594fe151d9bec199902c4c70b49584201743c6b53103d2fd
            24bdf078dc90b5a188b4f8d772179988d0416c94d4c57c0860b9d7b53d4cd261f332a1851565d52ac37f008747cafe32
            0f363d9beb6e4117db43fd8aeebe5e0ce2f54e3f0367eb3cc971bbe0c301a8e52f96094936035c6ee3ca2d13db483a0d
            d04dc16247de0e0894ad7cb7e1ae7ebd4f8f900582b20021e77f70254501c6ac3dd15d43bbb7931c5283244312158c2e
            b1b3e1117e194f0a1e4c783efbc62c9f81c21562d0d34a5f042b5eaaf32f31f95c5b055f4e7a2070fb096f56c415549c
            de74f3864e8b9fc27e3299724b4639986044b55928fd6972785b280c25a3e21aab814ecbfb0c3cbec0914907ec907f25
            a1d88bce3d319ae8222a35945db62af7cc75cd29c1f5d98fcb93f750dc3031076979bb51dfc37d23e8eea78073a24d3e
            26c68e7bb10e459f2577b90080359ae0aec10318dcd9e0f9e34029c31b3e54b1855645db420618783346dad5b55eddb4
            f977b326a655525ebe2195eca9cec38a3c0d2273b77d3e68f1901c2ca5149734a51177bcb089476b18cba09fa8b9b46d
            94a2946f358e1decb1998652c58a90852423e2c85e79d19724461627e6390d1a81fb1a72f9c7edc4bd747dd5c85217b5
            856141028414ddbe71458f0a0b2b589df2e1b051783b8f718676b1defbae98ba496c2a935e92eeadea0a8393ef59f9e9
            14f0743fe65640ddf9981cea6dbdd957a534ad4e790efc974ee89938ad99d53c5b680775399326834729bb37b082e795
            f8d87f52e6c8a8db68e515c277bbea82a7570d4280896c987a0608903e306c632a223c55f0ea3682039c4a3f5440f4b5
            ac3e6ed2b2dc900cecc72b72f50e49b2629ad30f0487b2707b86286f8c4f55659b25f9bdd7a6af460cc3c57a3982663b
            b717461581e196894929d84153d87a7f482d284b5b894ce1a78216b2a011f2b88742cee52d5133e8fe77edae242f5af9
            1637c37ffca32430509b2fe4756303a9a3659fe32528af1e10d8d43bea991b2d109786cc66d35b1d78df254b92cdaa40
            f91a987e4a922ca81050e5bc3530ca85493bdf2a825374d0a8310a6860284ec3ec732326eeeffc42bbd42bc91b73e5e7
            c6b599d016490637629f3876c3e42f8db590e66a85a7838c818f78fffb4853cbef09434989803545dca87657cf7c7e7e
            6afa71382bc10fa0bb6480f243eea1b861101006fa0cff3275621943cc58eb4dc3a0428a5e425670fe82268de71c511d
            8ffbdc11b0d0f961120e971015ad5f448886b802e3fac11672319d487c84f1001339cb969784cb57344f2807f8b425f1
            d73caf8496d742ed237f4c9fcd5a4e84fba7e27fb1a8ae12c4f0427ae24e910d951bd8c35d61f8a678db01caea8ef789
            a95b62ee1b8c5d32c6baa536ba88a1070ea61aabbf59294e3f6f974c4c91cafc5bbf6b7ecfd57a18fb7557d71e06e900
            d281b0b49aa00feabb35714af33870edd7ac2393d93177f79ee5606c9df176f025ce49a6e5ff51a2a412ebf86ac0f404
            71c96ad4c119df230be6173df530ed656cbd8069214741ecdd0271c603fb6c4a8614ff878d33e726cac6693e938ca3fb
            a82c4995c14a2d4af9014fe4c4c50b794cac596b52189f66a7106fb325b526ea
        """,
        message = "0000000022e4842c",
        signature = """
            fed9beadeb5b48c65e7a7e263e45160ed5695039ad4bba85d9cbeac120911638580970eb92b529cd948f9b64901baca0
            37a65f4d453c32b653af2e6392ad4d173063cbd56837c338f08e7e154539a13c99cb612afa19a574941b3eb0142fa4f6
            21cb389a11d6415ec16a67b2ccc4e40928d04bccd753c6d66d31ac89225d9d0f8dd69261a7c38628f5b3d4a27e500a5f
            c43d442bcb83d967ab315076fdc522b27d78f617106bf8524e092cb824bb4b13151951081d9619c70696be7b17b7838c
            d6da535d0f73fcb7df6f5b68c4ff26a0593cc1ff14730f17a6d9546d1352f0f79d3603f9f18c9dcf29b26369e49aa6a1
            c3f72fc02d8ae5c533f5674a0b2518bdbfdd8123d1103636a5f1530b9eb50f38ff536156aedd81b1ddca33a139fb60ac
            781ad55e8ffc2847dd196ae330fdd19055ee5797ab14087ca34eefa2dab724544268a35908dd129d771fb7f1cd198874
            7daf0b5324948dfe7204e593e5c0ecd0818c64e4960c2244a2ec498cd5c81e43c49a962576c2a717d02b48949aac9ff4
            19f87d82d98cdbb000e4689d56815bbb090711f6b2d6636a9a3c7cc8e7e8b785e3d870a043d0766513d4b8d31f2b5fc7
            ac7b79108141c6664aa56907cdcb93bd0c1d3a2832c566116c16268c1a84cfcb0e511751872833ed49721bda3f56f66e
            b8bb2ae52610c36ffabf7f897761abc736298a949158704791b8748a4749ef84918bafd05569ad40d7a4ea233e5a5a75
            1419580c3699bf370b52a8c45ce1b975228faf9d32fc0e78a18df1ed69d1f54fb7f6d4867fc5f35bffe64097622978eb
            b8c6bb0f175643a45067d3d15be5e40eea0e5ad2d5209b7665db218fe4b3bc289be683496b27af28754db025f678b1c3
            8b9e024ea32130989481e46d0508ec278d934e3426baa316cf6b92593e2e9f757d08248011c0efd381cbed5b9c7714e4
            00bd8a5261110ca7a34771237199e38bb4e3c1baf321d34a63150fe52f3d3b6e478d4b49ae1cc09c5be9492cac686f98
            170a8af520fc2318c0e36275b6541b0f2fe1d5c0c9f85cc2ded70bfd34112e05369640b2bfd8ba857576f72aed9dbd54
            a9da3ad0482ff80f8e07d8d9c245e1b1a8605c6319b32c168899385c22494e5de4dbb97ac7dd11062b79d02afb354b9f
            765df6753715ce86ef6fce08371a3c098c3a682bff2c5c38ba6635725bc075fae9716edd252e8a123113ff1da957675c
            53fb200b405daf529496af33423fc1cc6f57a4c0eff5844f4eef0105d0daf0edafb99d55d2af6851929e925efd24c2fd
            4c61e794f4f2f069510f34cdd862a23c29cede896730449d87d9dbd26e3f05df3282fc9ba0704d08eaa4ac1b1c78a32f
            e504adc809296e53905294eeacf758faaa78b4dd9dd30929b893f66d92dd3310a06c5e6cd3bb9b81f0246ff39948abc3
            8959389aac17178db6f4c4e3f6eeea658ac1325eadd918a03b3175dc32f992bd51b4d4a1fc68f47a8907662807a99403
            86103844ad3cefb63f74c4d04f75160d51640366f280db1f871c1d6fef98a1fbbcbe16292e0eb680be19982603160b02
            2e02f185158e5168a9c137d61c9f1483c37d2f35aa7c29f78adc2cb875674e9df246e0dc12a0b96af9f1a99d0daf5cd4
            e47386f4e08043d30a257991335aea0940e4d5e2fd41723ebc9a9a198fc7d0bf01485dad0fde4f0ad639d9c7826b0fea
            7f5fc5503db1b54676350c2218579805483f7fea4fffce077e4e5b0beb096f3711575d9703ec223f0349c2ed63f11098
            de8c73bbebc1b4d012d011f40a1e430b7e910ffe8024e541e96f05c600bf4a7a202b2c6f6aba29fc9af4636df6a40400
            1df1a9b9db78fc68460dc333e75683b9f2fa1f8f6f5e005363ca931356557f1cc16d600d48dec96de15065e87d0ab56c
            8a8a8ac8d0a9c0deff6c2305f2a418eb5ec3a473c7cf419db05ff3a8b09e2f1d969241f65ae6885266953f231c5bdf52
            b7ae777d4a5edfdf58e808b7aeb913e38e27200f15ec7bd3c47c8485fc4f40a13250f111a37b588ed669e01121e82f0c
            f25b8a25b80fd00534064f1b716a8a8906bd894b2c03362c9fc69ac13a462b476e6ad79d74429c2264f0f737bed66d8e
            b70afe1263762ae4a981c5ade7ff4dbb62403b233bd9fd98d7049de1708cf4dd691721cbace8833855e86b9f6c7beca5
            67ae8e8daaaad6aaa6eb28516d3495833bdb24fcbd673f9d3365f5f0b7f28bdff27e7d09021ae70a935138f94094e460
            f3a5fd5dcd692852c5bb00c3412d5056929c99370694ae437f1ada7ce8d5b907a9640816400e81087fd4b27f8f34cbdf
            c125cd6a12ea0ac77ea0a21513da4a801828cf0451bc2817bf00aee26340ad8adc43d9e8680aa43f9336e353089f20bc
            58ceb6a651c7c0a7a4e5e3176de554423136c9b4cc4f2d1d4c2f4d95cfc619a0102db32e5d65cf284968d4fdea513a2c
            e9df9af9b81bcc15b5d118e2ddfe7af02c67efd0c5085140065842e5585736fe8c75f4ae73469a084227d02e75540b2c
            f34eec3575d423f5e8f36feb34bd68443a13edf835c04ecd2229af57d0784fcd399e03531a4767a2efe9efb9bafe606a
            bf6c98e3c2cc467a2efd9c0f0d1c9adaad53778ec36aaabdcb4be383b625d41e5afab6be83194fff130b83692f0b42b2
            8a010e2c2a22bfd2f55bab6851a482eb8216b2aab0e4b7679d11e695e7281a5bc9f919723cdc86e7927e10a680c51974
            9b13b8575f5e3d0f2afa2285e9f54085dd222dc391d4538e6ebb2a7c40f828b355b0e08bec63e9630eb7ae2066d99a2c
            a4638d37264d47f3e202c10a81cc40e310e4063dc4a4e05040f33b0383f7cd73d8af2aa1538aeb2f7fdecff7990343e3
            b63e90344205f6e6edf9a82d3e3ddace7e2fc7fb28710a4a0154067f5b970ae5bb54208215115d42a395c678374c36d4
            a8d2fbe960485399fe863eb26780d354b78af2b5e996cfbc3b9aad9bc7397668166c924dbcd5fb8df251ca12aca5fb18
            bbb3354c11e1e5f756b29456a9b4f9b5c731015f16211640831d6532f30f158a75a4b9f4b654a0421fe8e6ba8063e029
            a788548b71573fd2187f04be5a155ed4c15bc0a48f332686f89e9739a60741489ef06dda333d10495a1bf658ef262c7d
            4eaf4676088e4ef450fbd72bd27137402f472ae6076b1f8c68c808f0901953cb02ad80371066da71de55d8412afbf205
            44fa09f91b77859b3a1a8ecb41be88c915be6387e50b7c44d8b149aaa6494c45d2ab5d47c373d152d1695a9a1572caa2
            24252d6973f859c7a43766f63010b6aee2ba254089f051b958288271a25d34d890e4525d86ab08b6ffdba5a538f2fb92
            834b772982ae18952716ad5ed36efdee5838a6a67ed7e98c239770f1ab98a633d0ab2777046611ce6ea34cb083d5df7e
            045cc104a7f6b168e7ae3baedde19b9990f86f9ec9c7c0be25bd36afdb7bcccd7622f7635469400ae41b40739e493f52
            9e82d713d2cd98628adfd2054c021ff95e7fe8f9dbc5a89015897e52cd61d826f85c073bd8bdb88d1a308e13c99cfc72
            6531f97ccd45fd8e74c349260da947a41ce72a6ce33faa712bb6cc80b32834e9bf5deedbbb2bc269c4657e7d2f028cd5
            f13c5e00e3a1183a86d831b7bc8f633fe787225d8a7fe6c1a78333c1a33b6a92a944354fce89ffc885f553a1a8455b6c
            d59ccc6040319484e29037ebc1196dc41384ccc21abe5ad790cfd3baeb271c9444622d00ca30bb3f0b5192cbc9e136ad
            fe4dbe37ae00695014c6956b437937967b2816b7ab4c3d7afbc613a358b46d7bc4b9ab3188ee0401ef319ba2b9250d19
            f55f1d3ccf4fbbf3d0164392ce87ea9c6daf5436024224865f382dfeeae406bda19a940fff3b22eb4e29938b3d9ad27d
            4a0c8e209ef2e4ea2cc5e0665432443fce75ead0ecef657e9f29da11d048dfc642fe255211c4babb199324099beea858
            f630e8aca2aaebee5cc3924032c3deaab26a279ee2121c9cec830d3ea968bf0092e35650c33ca6d4f2e61f26d54ca6ee
            49df0c24f31d500fd8ba31153b20b3da4c8e57605ef06f619e5b2ca4e03cff94703e9357bb0dd6177ef879c83361d35e
            61fa543acfe748d05b8423328cbf7aa2936dccae2e0a4cdae1609c3d9a4ad07e34544a4292d5b1f363a081c7ff28d16a
            9fbd7cf98b34554c35c664eeaea00f59ff6d881c8b53aebd2bc68583f1dbcae7d30ad896108f3c88da985e6856f17af3
            9a8789ff19700bebd02ce86cc866f42eb986e631215a721c3571b29c431149255330c512662160721ac2880d6831b662
            064e2dfaf14ea3654239b77c2f77d225736654ec3e2cabc9e0e4ca59520106379f103583fd8b2522c00372d12ee5cb91
            dea046c7b7e90f9342d59dbfc3c531222b78824e9be35f3337feec10e8ef8fd069f135b601546d25b15755dfd85683fa
            2f88bb5f7067813d8e5ae52ce481695f2ea825f4c5bccc74038326b542feb64906e2a887407f9d34908a907e8904957f
            4c41a2c5edf3430fd5abae089260a6447f4a701d4ee75c788102eaabc3def7798f76d3751090d9aca0091502ab4b249e
            089e1f20be08ae1ed70bcdd880309f5a0f0cc6515d616bb224a804233d5113080b183a729db0b7c4e30a0e2635bdccd5
            f71e385e8286df23252829424b5d66747c83888b8cbbcccde0e62e3b44526d757a839bc5e0e8f20911172a3738
        """,
        isValid = false,
    ),
    // invalid: InfinityNormViolation, BoundaryCondition (index 255 is exactly -(gamma1 - tau*eta))
    WycheproofSignature(
        name = "mldsa_87_verify tcId 152",
        algorithm = SignatureAlgorithm.ML_DSA_87,
        publicKey = """
            17a508179b35057099111733da28fd1a2265de7d8ab22d5279f13bca84cc42a5b8c9644c121e7e1b81723c5295be288f
            b6c36bfa188b6e08d913a152350947fa2c8ccc3fd01b319f65a2058a1dff54133946cfeb408d0b6dfde6bbebd7e0591c
            fe83b8b5452ceef6c855f7d33e06a0d269345089ed0d3ad67d84d8a4a34d16836004cff125469e8c3387abd788b620e3
            0c1fc23909117a0e34c42a6631d9791347b1b2a3c9ab3082416211afb7bc3f6ce630a7019af19f736cdfacb1e7db66b6
            5ef56844d2a2b0753d09283a7a0b66f77596384e95f7ceddd1c4ba20edc11f1eaab695bb963f6eda1c383754aa372a0d
            7729bfa6e0f142131c2367ba3f89ce3de6c357f9a7225b7cb85f6b3e8a3a122e8501fd1446b8152a415c19dda1d2e459
            0cd994f6664b4d1abd7381468c3a085abe2741a0cfbb81880664b271677245c4a471bf8bb8e0192eb32e4fb5e8560f3c
            50d6b19a353e486d0fcc2a35ac046286e707e095f61786d92212686a65d39b6863e0f8cec1e1997f2f845e4878ca9df6
            50c746765296790863e51d012d32dffcbd746aa2276d04c0a57cd1b3d6ed06c0d66a0897aae5c49c97b6f19ae829baaa
            fbfed28a52c05963c6eea9eff69528294207f8cda75280f7c486e6848791c8e37015479f2e13c28a9fe654dbde116898
            75203aaec51be3da7cab1cf31e4ec476c0c830cbdd04ac02167c0a6fbfdd6548b1fa525d235c7e3fca8d63e6427503b0
            a45c0bfddb428b837c32e8755441077bfe1c0142bac357b012a46545bf4148d465472dcf89c9d73b62357087e229f53a
            450d3cce41c8ee21a9d54b61e34a794f5b1406a70724ab0c3712c49df231ef30a956075e907c51b63dd1f9453dbe60e2
            5b0f3cc0354dfd7c9119313919e77cb2c92f544d3e5302b8827603e936b567e99bfe9904932585a9f01a5a1b5bce0756
            5f1d84c6b1c5c86259e1fefcff18cd06861122be6836be21e40be4eaf6bcabee8f634f95520aa914bb51c54dbd67d1b9
            dc5e38831e786c283979a963a3206b98e339edec4128b0502d4d47813869713e431a529a03c7f54b50123680f2b7f256
            f5d2b40642203259b9e85c62253d5670ce372193f28b5aa48ddd643c54756a2cff808c109f74772961d8db6bb8a17547
            c8f29c7f5ff3ea06740b867d84917e07f3978ad0281a20689eef58467e768b6178a9b36a567289fd39762bb3e4254031
            b2798a4550857f6af369d484392cddd7b48eaa2942e2cbfe754d5ee2da2b7fa71222e4a525ff5224d551a778ebd828e4
            e0499adc74ff0d59a5abc78ad6a8abafeedb3c99045a14423507f85597b1a7f540982f7d72ea13449110b442d54b7802
            9b4c7fe3b49396dc6c3b7d58792538fa907963de10a4b724548142541cdf1512e0f7ff1b10a93de63541b8cc3268b4de
            20ed26739ee8973b6507ebe48965602c35fa3f7d4278146b598d7d7044e16e97e9351f7c51ac25573b7232ae2432638e
            9166190e7f7a7dcb5096ecb5d10017cdea2a82b4f56c7385041c6919a7e36e11beac77ec3f25df44e7b596c1542c1e37
            6de3667c0e903fe25b57c338e9d93c5570c484f0ddab4f57d38f292b23599d9efc7a9fd9e078aaddca0acb1a196d6c45
            d3c8be6f39e8cdbe3299e370b262e0bf6fb5f005cae2b12879289d00bd8039de6a571c310d87557f5c9a4f64a0bde717
            7a8464722a04bf87fa2cb0e312d4fa6e536c61d65dc2c1baf144b0d1d1d75f4c860626ff773933efa9941d105c53a1d9
            2c4f7c7bba4aa969590acef1e50901870f59715ac14d9846d83871a77367be57c63f88bc2c02eabafe678f44925a3e60
            5979282fcd3f284736a1d346c033cb782dd615e886683fc37cd87a91422857774c63c6659096eba393c56225ed8c3485
            b4f89ecb07d53526281a6426ae7d67cda52fec5ac32320caae9b96000bcbe9e8782be88cb1ca6dcaffb74ef04c77e03a
            994bea2c89e4fcfa44cd0c9f4e30705a8b7b20df8c76b05a4479400e07db03d243e9fe4c90d34e9245f1e574be9a388f
            5355482077e4e98b919de024e666fdd7d51ed2a0d58a823e7497eb07303cf1d6d5f10a536be980220de5856727e5c139
            81839cfa19740988e7771a2b984f53ae3a5916ed881a4a90fe524f0bb3778355882864f8961fade32e656fcf9f524e74
            8c8196a1f1bbc57bf8da7b36de9b0080f0c7bb8487a2b7bb7a81a8ff43a2539b367c9a48c70041520f05ca3dae316dbb
            e3118218216f52b7bcdba7557c4c9d861803a5e2ee01d3682e1261d7cae0a99fb8de909eb2bc1e112aa43cc2fa9c76a2
            22bd85faaaba5d9ec2198ac45a295181a324a0592632b89e2752582cd5e01e1a610e7563faee10b76d853109e257e7c0
            c248a9fb7933f514b07b4f4e3a4a3d2cd22e8cc45ebda3bef5948aa050f01eff85ae98d19f69c51e67ff89f2df0c5268
            acfdd325e84591317e05cab4f9e6358f249c4ddf4019fbc8f511549a733898a50efa9e0793083de0b15b5bf78d9f63d8
            df830d42df2fefa27b89e0ede2a702eb9467118fc0ed44edc63ad1b1935877c34843fea06fdf388bbf83e501723a13cc
            6cc2efbb9691fe28fc1d45270591e5bdf7aa1c82673544ee29d9e6c9da3328f21e9729bffd7f4e56de585909679a7403
            7105fdac3f51ae35f69d9763d2e4cfeb1d4a8fdce99bf1aa21f866a9f523b2a9549e12258a4d19900cf5db37b67da19b
            23563bd1d701c6106fccb28e4689c62e1a6cf1abd763d7239c2258b765610d4478be9f1650cb8d18923592ad0024076e
            52f9bd0a3894fe97bc0a1646b4c37f62c27f32d0df270260f47c49a5caf110e4cf80168a7d54b1c70bed9bd5d9a143ce
            869a05cd44ee266aecd6bfedb39be79e7c7d5c11a99575ebc0f389cc55a4fe1469a2d61b70bfe4b74e3e27521a037d2b
            9f4fdb377231e2ceb214ba90f6953865c683215203ce963875c6524c01b789e0389a9f0c386eb236f0dfba6c95df4f28
            ccc7ae7cd473f9dcd20817cccdd211bcbc78b064e936e4ba2813df531128428ddf410e6ca07044aeb4cfcc0a16c995ec
            51c8af16a541ce18dbeb69a26635632dcc24ee52a5eedce38c502cd0e356ec31341c893f92e6063c3a160a53d34b85e9
            2357a8ebaaad8f206771be43ee48cc409825a7094bda529ee18776d9e67f1fa1c1419514309d70ba2443be2f63b69434
            78d6c0f56dd058731e53de4c30bfc7d915e9284a56248e81944392881666680d4991f04269ec9a83b24b458ed59a6c27
            4de452ab3013c103a4920543e6a7d22dadfd764f6ea39d49b910ee0dc216e547aa5fb4382a72a568ebe83ec00416fb58
            30dc21c24ae72416602870cb52c3a8a1c4c12a4b287b9b800d31c287ca161f404a9e598a5358d28b3aae43e534846bcd
            0d7a9c7652ae01e6698c79e315aca8198f36de45af7084b1cb21ca2ba0ee3a547a7343a10ef9e3fd17b0a4060badd140
            9a0562cba25b84fd578268fac53cfbca08e6cf6e5419f57262eb5813c1d1324e0df1d483ade08d8f6c62498e262485ac
            7c2872b11b42e5c1b797fc12e838b38a711d364d45cd1ed35f7faffdf4b0fb0eaa312fc3d5af77909b0649cbbacea10c
            9831273922b5b05172face9ce6cf324edf6e2f5f5fa0a9f0463eee938b30adf3e55664f94d274cd87dea901a7e08e805
        """,
        message = "496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465",
        signature = """
            e64ca54d06cc7b7e42463305c8add1c0aec4c0fdcdba398e266a39016dba0bda18fd3750ab5d4f1b5d5a273a2ba9a226
            8395e3f2c8a433e814f42d16715a3fdd6bfd673cfca09fad3ce1be31db10220c9281b7d83c2d14468b4375cd88bd729b
            a62a5ef839890a3cd8f99aa5426a023e49f848b22c69700524fa0cc8b9264cec70dc8f8d96456235fc1181d3b8c293fa
            0cc6bdba9a9e80b9deb9481752c834f0a8b4753d03c2925e0bff418b4790b98cae72f49034acee1c017d01827c3cf8a9
            72e019874a0694e22eba1304cd67cb6b3a9eb5cfbfff776fb6ce62274cb7fff255ac2d78d6950bdce8dd9f3b5aa332db
            b82eac197d3adfe07d93daf72ad620c6dffa4b269e57c786fea07b130c766b77b1d896327ef0e7bd28981566de7cc0e7
            38d1dd14d2cf24bcd3c7ca264a98504dd3c19ab07a910184a01955a6664be206a0405bf0d73e0fc4260487cfe7a2813f
            ab7f24e2987f6f9d8d059236eb71e734ed93e0b65018c53c8da90c502d70a91555fe9559d2dcb5d10584ee1d95d98126
            446e157110dfdf601b324759539b61b4f72f7edac0e574b4a294ab700c646e307683f4716410d6edbc901c6edfd871f3
            e35ee41a36cbee0742277147cce8637ae261dca35241d343b50730231bde66e27d401b52d9e6fb9561addf9ba3b26b9f
            daa3a1730ca6bb83c7be92ad779a9281213f55f3dacf8e775e364eb73c9966e30aea0adeb2c3172b5da2c5750eb494d3
            654d35b82e3a1d292708b0c27ce01691a66c84c0bd50cf8e31b174f8e68fda6fa4542335502a26d6c13b6529c69246e1
            8471b2c0e6235617ae9a091697727d6f06118d86b507b51fac58b9543f45628bdbaad7ff63e8ba040eaeccf777677da3
            96a7471b5515df92c06db9c9da229b484efa21176b5035e760e82fb59da003548331c686480c89e1b0e90631e82497f2
            204171d46d164dfa203bf8f6ba3e11be018b933797ac3a9e63eee10a6a88f8ffc4fb13f2ed7432de12af796157b4a8fe
            1b4a0424d1e3ec4d2ede5c70d6682115a54124e7c4af84918d10cc6f414776bd6dad7c4919808bfea24cdc5bb8d7cf7e
            91e2d8e7f5f3121e1a4012562ca278d45d91839a919e0c2467a262f6164e629324a511c4fe88a609b7fbfc91128dca5e
            cd7c3a6637bdbe9ce230ab1b31968f5b7e7a359e182922810091df6c1c3f29d5b0f0a730a042a862d0271e29545b9bf1
            d0a761fa8dd0a74f444e442776ba795b5a182d3aee03767b14aa816dad867cd59ee0f5de2423b8b234005c57dff59e7d
            12ff17ef50a60ba78b8a608881ca7141a92ad51582a9bc6f31335d22cf2a86bcbaefbef9b6bc620b5dae5db7284171a2
            9adf9620558142a6fedfa8fe1b30c1ad126c1948424b4c60f6c4162c07288cd45f7a535ab939aefd3501b6e18d3f5dd5
            9a29aad23be514ad77533cd39a0b4c5bf0a070e8c5d7577f278408527dfdaf8d497afbf622b1c9a6da7e264dbd954e0d
            ce1cfbd1269f5a9ce82bf17412c30b15699d15cc1c3d1fc6ff2ed249916e008e9d47df949d376958f5b573bef1c9acb2
            ac56524d2da9c05dc10d7abc347ee822cf32b6ca5f9dda1533dfe4bf8e2887e98962ae090649859c778dad5698f52c2c
            14d50a399a3b6a0dc13176864c852890c990584c7ed644ef1f2768d5ad9c7365d60e047cfaaf73312f2cc2ef565ab4a5
            46952dda5d5aeb54c5decf467bd93cac2dff73aa2401fc973e2c66c62c8f415cea0f0044423244bdab4fd2df21b24aa2
            8b19d14cbb7648aa3f7b708f91564bef5721eddb5a4e77245baeaaf4da4d039d6378f4cbe796313378c85dd0e8dcc82e
            ababfc3c1328fdd8806555784de28a33a5a7e677649ca68224f023c3e2a58028280c6f4b36f373d484491442d00f0482
            3eaa6493b6d718986727c6cc650fd17f413fb3bfac79b9fbb512ac52765f1f99a4961962598cce1e9157bae68fd847c2
            641551e190639f59dd3db3e3f6437689653a2535d2560336e6e5bf219e1eb0a14fe51c7dc429a4e12e5a67905a3cc58f
            8fd0fc4a5f7997d302bb558129d97c57d28868a12e76cece3aee4f61779a796395ebc4df04275674622ad9e56d8ddf49
            4204b9ec6abca5118987b13ef23adf25cd6e70881ea4a0ca72dcf56f47dd0306fe2289ed7c75766abe6b7eeb5813c233
            81faa978534f6426b0ce642438c6236f0e85fc732b651e35e0a7b6b6b31a35bd4bc3c9cb0b6039ee34572456984a612a
            e356bbda3d6e6381a839c0be24229329998230f2aa58f3803e5483c463ea8cd91bcef006d4053ea088663659bb06b420
            f22b686ab30499a33b633e88c2d92192f729172942a9489f2501bd4d9a173af889968202f1bec19188652cc1eddb4b53
            4140370a47058483373df445cc87ac6cc4055cd860e56fbb15b58a04f3058da01fd7792e03860ff14b45c7a7bb78848d
            9289fcf80c31a2d6386406b7aed445b00ceb466180bd05202be270085b6105542875b7c22db9ef3492a2a3558e4ff791
            ad290ac730c709be7fbb668ab5abb6b57544f423742db8acec9d3456ca791d8f057c4fcffb7591c6db0cf27368c74c6d
            48c1bcd8e40b0ee846bac7ca11c4dea9a0e9daf3e606a51da606c1910477873ab041d3cd741c28b03824ae4208705d05
            b18b16e7cb97070581b270aa7f36f9baf59dc80e90d658f1715c094427fe8269f6a701258db1e8553105bb01c25f24c8
            4b17810373da5b322a2b599c04528a829208a4b9a2012e410b90d61a4faded58951375d9277363737405de4b0bf95e58
            bad99432064a98f2c025e2b19bda533a17ffb51872e65371002edb57dfb17af974e0783e97b6709f38e8b718a9538112
            f264236283395ff2e28fe93fb5da9ebd3ecaca89399e59b7cb3925b528dd56b3ee6dbef8f353be719d0a3f07117429fa
            ac2e3876cd166881a00091bd4481027e1ae68d912ab4cb28edca2897798129caa1c61180ebf6f3d926f6b4d20333714c
            0a7ae71b0ac0cdd18f0196e35f6d834c57f4d06854c1fa9e6ec2e56cd65733bebf549f2b950afb48093282c3c5c0d028
            0c7e6a0680c1937d76a74913c2500e0605442503fb3e62a2fb332c3e95d716a80ac00f4b80618e381cc791214d301293
            02d1c053c8dc9c0d2e7abdbee6151565d97bbd336b1ff7f0100ba310f7caaaee78840e87967bf0fbb76e37e587128131
            e36fe2f0c6d1d8434d664c55f9bb5087dc90892b1c1135c92483bb53e09b0fd1f17bdbf42fb6b7e8a679a9a378fdd9e9
            59551b89d79b70c985db01acc19d2138718d2f00329510f898b04e56910b42b7e66d5e6dffde1c6e006aded89c3bde24
            e12275fc1363ca216c0b3763b07a3155477683d98799b35a37f68c5e64fdb36c36087bb3c82ca959579db06454b9a789
            8ff61458dd20afcedd628b91858cc6a2459b8e816305ad70268ce439a46a3e498339cf0c753a7caa72bdf78e81076757
            37c906aed43a4dcd08ec8cf1d7434cd4bc2e2acad82b8de4c09821070712b8623b6ff7a1e2c9f21c15299daf8a21e0b3
            5a8c085e88837ebdddb78ab856dde87cb17024fd2941d800271c36e24d035b5c9a0bbb21fab0c83daa6079dbfd3bd82d
            9d9ca3748550df505917648269af2fa6e672573440d29f2dcbc492091ee0c690643a72fea6aa57845adc2ec725b4a8c2
            fa4ee8dfa547717dd83c1b4515d518b0a7863da396682e8c2a4722a1280343b6807ea6976d1e974591c0adaa8effc826
            1d0fcae3f4fb814a947eefb491231e0fdc1a6b0c4fe349d3a98070a13c9097b5cdfa6da06fa2113a11f5bbf6cee63408
            ef8b3c99bb8b8c1c8110ce17e583d51ab6d70f4d1c0ac7dcdc48a7e99996bc8d76da18ab4824bc66c758937f45caa056
            0209031cff3cf9c0fce04ee46be2bea5ce1cd04c7de919e44708a9f654aecb743479054a569b42b408399afbab7f60ac
            394047e013663914e97118dc98d7ae56d9c760534ed5ae322de0f3afbe7134ce67f7a9dc16131f11edeefccf1bf3d1c0
            e5cf308caee2e782547eb708ec8559e7b972b5ffafd3ddb4353ce470889f9d039c156cf876b101dbf17c78bdb1210ed5
            bf243560ffbf9895e3c9c4212dea8070e6819eb61a8e702bfe1a2f4716d605d916011da7cec37f7d34f6f7e883a9fa2e
            4e41e342976b6d31afaeaf570f3b7d3ec18ccc7f2edb8ec60e603a8650db0e3ad3a001774c1cb88b83a91b6fcf2d74db
            a3a7ccd3a094b0ecead00eb204694a6f5f9dc56863e5ad15988bba8ae05bb840792dc2414fecf6118672a69e09999dfb
            a9bc976f2c7ddb85849d19582cb2a7d536b764cbce0d8aa08824369a3d46dd2e8a66f36dd98a95a2c15357a79feee28f
            e626b209444a04184a36bce26228e38df99d09100f25f968ff8012226b06f79471d948b38df6cf62929758f3c182dd17
            a601c8c566947e16ae09c26df0c3617d48ffc29506ccb27c8884c71ee9e5c8146253c5dc6c5a55c26835ede3e4dc1d5a
            f32f94238e8d38908de543d8358cc488aaeec89379213276443191506e6dc90f0ff4df5ca74a14991b56038d0d96c1b8
            571577e2b5d9e3caf45e16c82b66899a0f120caec9b3afc06e430c2bd17171b200bac7a6e6f552a5c53a443a3bfb29a7
            28459d823ce2f5f983ead43adba927670b70cf9a3bc767748682eea8944f6ceda7a308a117bd11913df05028fbe9d5f1
            c80f89ae70a7154ecc751e5dd56d771c1c94613734fb60f00b8da2b4cc0259f4e7a0c89ad391870d2c31b4a0b4507d3f
            04e2b8c9339236b9e67008442c6e42a1d6306661e79c33599876ce00c4bf1cadb8dd573f5f4100cad6a4c7cb0593a374
            8e62873a8aae800df264c19a3bd3fd2ac41bbd77e153fae98fd320c9a00ae89a4c0bf78324b2bb2fbb9d43d38e4a9c50
            1d335e60558ee4a87806e5df8850ac901c98d142ad8921a7a3ada3c434811376e6405ec0ccf56e62747058a4446ed945
            50bd04e7a91a58af108cfa388fae09a922ac62b06f504fff997ea77d2306e08fa373f074ebc1472969d823315d75ff9d
            be6790464dcd4197ddf6703b94c1fa57a143d2a6e6601540db06fcca220f5651a63c7b28bc72c0be71f2684f55543ec2
            13d2c24ab5c4832c14e1bbcac15a26ca06cf572014a697032d37ee82f8d4f8a28f559a27c2b1a6d72e05977d693b39a7
            d864bd7de86685a3a6e49873d37584ad64af53147b9933fec9ef83456570c192970a0d24a11eae826ac0dd7aab41aa12
            cda824583307f6cf87d7a8caaa5236c057a467364320c44a387bafe2457667efe0fdf3156ee368332d7dfab7142b93d8
            755b1b22b7fad36549ca9490ce2d558760edc8619c8881c40de29b237d299d3851b377e1790161622c2933f5bff17b91
            8b53f6ad71e6ef7494249b106b0aea6015b021011fd3fc39ba3ddb73e4a87438d18152416a4a2075e3db6ddc547c575c
            fb9464b2077e4bf44f26782c0c83cc37535de0bf3420437dffacd9694dd1d2c51c93801be9feacbc777ecd3acc44d179
            245f51836e368d0a39b18df36cd4e5dceda5d4ca7297f7b86bffcd25ca72ee6b526fa5c71329b6cfb45069028c68b28c
            a7c8c21a028b5baeeff3270630ac3435410279ec5b95e84b8ac900ec2eed68c6f6de0302df85125ff2969b73a3038c2b
            594316ab8b354d57fc7cfe4798870567ef41d614f9ac9f5e05bc8291226237e167ee2eb13a491f0c36a6dccbd87bbeb1
            72a9c5e5cc3b66478850266c6a33d011b409514680c7d3048c32a8abed47646aed48906d34a76ce1b41eead64db3337c
            6908ba977618b71aa6de20a0e089f213458e8e968a330b7d5b9f9ef7c935164aca4555c82578c7636b56a211a9518447
            31926581b418eff3a369c712ee529d4d07c5f21c9da49814d9936ae0a7cf458d76cf503a8772f75a716b8d2503bf52f9
            8b4cef5277e7cbf59e7c27c078b629b4201e63c6b9ddb36b78e7dbb544029ce14692670fe6d415a717705cec7c61cf5e
            e7be3c9492e2cf309f24474aacdb6453a22a0b2211e49952154fe12ab992f13bf86ee61ca1bfdd92057dad40dba3b2d9
            69d42c44c837456dfdf76054947e344141062afb68b676e00bd5579a6a5c48a86f292ac761071ff1444e2ce62196dca3
            dfdd700e8fdc5602ffb69418b1ab4c04ae5b3d230fab11aa0e24f9f1dd15272d8f423aa436e639f9dd9c687873a9a6a2
            57dbb2dd6a38945a8a6000dd45d5729c1036da1616c954c8a935c44d31029c1b9fbb2d139656cdc1ac95b5156fcd106c
            3a17ab5a74ed76b916d56b73fa973dd1028bc9c834340a98792b1e8223328bcda58efef5c2cd14e6ddb4cf3d8c6ae49d
            6ace53cd1ea3870de6a911b3de52674dfc09c8bc8432737f7141e953dbac099e1df807c715d5c716a259f054f9bacdce
            0d91f461e0ce18f12b47e5ea9eec1d1cdfff210f67054e51e5a3b8408b882f7f53596be0e4fa173a4f555d616b92b2f6
            16172a30627d9cafbb818ea5b4d3ed00324c55616ea4b9c0070f2c2d377f9ea5c6d0d8005159658ea9d2df0f359aa2c7
            00000000000000000000000610191f28333b40
        """,
        isValid = false,
    ),
)
