// Generated from the COSE Working Group's examples (Unlicense) by gen_cose_vectors.py. Do not edit by hand.
package dev.kcoap.cose.vectors

/**
 * One message of https://github.com/cose-wg/Examples at commit 53c9d634333bb4f529d78f5980fffa2667ee2c12, in hexadecimal.
 * Those below RFC8152/ are in RFC 9052 Appendix C too, by the same numbers.
 *
 * @property name directory and file of the example.
 * @property mustFail whether the example is one that a receiver has to refuse.
 * @property structure the Sig_structure, MAC_structure or Enc_structure of the message before it was damaged.
 * @property key the shared key, or the signer's public key as a COSE_Key.
 * @property privateKey the signer's, or empty.
 * @property contextIv what both sides know of the nonce when the message has a Partial IV, or empty.
 */
internal class CoseExample(
    val name: String,
    val mustFail: Boolean,
    val message: String,
    val externalAad: String,
    val structure: String,
    val key: String,
    val privateKey: String,
    val contextIv: String,
) {
    override fun toString(): String = name
}

/** The payload or plaintext of every example. */
internal const val EXAMPLE_CONTENT: String = "This is the content."

internal val SIGN1_EXAMPLES: List<CoseExample> = listOf(
    CoseExample(
        "sign1-tests/sign-pass-01", mustFail = false,
        "d28441a0a201260442313154546869732069732074686520636f6e74656e742e584087db0d2e5571843b78ac33ecb283" +
            "0df7b6e0a4d5b7376de336b23c591c90c425317e56127fbe04370097ce347087b233bf722b64072beb4486bda4031d27" +
            "244f",
        "",
        "846a5369676e617475726531404054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-pass-02", mustFail = false,
        "d28443a10126a10442313154546869732069732074686520636f6e74656e742e584010729cd711cb3813d8d8e944a8da" +
            "7111e7b258c9bdca6135f7ae1adbee9509891267837e1e33bd36c150326ae62755c6bd8e540c3e8f92d7d225e8db72b8" +
            "820b",
        "11aa22bb33cc44dd55006699",
        "846a5369676e61747572653143a101264c11aa22bb33cc44dd5500669954546869732069732074686520636f6e74656e" +
            "742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-pass-03", mustFail = false,
        "8443a10126a10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c465ab05aac34cc6b" +
            "23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb" +
            "36",
        "",
        "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-fail-01", mustFail = true,
        "d903e68443a10126a10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c465ab05aac" +
            "34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c3" +
            "45cacb36",
        "",
        "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-fail-02", mustFail = true,
        "d28443a10126a10442313154546869732069732074686520636f6e74656e742f58408eb33e4ca31d1c465ab05aac34cc" +
            "6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345ca" +
            "cb36",
        "",
        "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-fail-03", mustFail = true,
        "d28445a1013903e6a10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c465ab05aac" +
            "34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c3" +
            "45cacb36",
        "",
        "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-fail-04", mustFail = true,
        "d2844aa10167756e6b6e6f776ea10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c" +
            "465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b" +
            "0916e5a4c345cacb36",
        "",
        "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-fail-06", mustFail = true,
        "d28445a201260300a10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c465ab05aac" +
            "34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c3" +
            "45cacb36",
        "",
        "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "sign1-tests/sign-fail-07", mustFail = true,
        "d28443a10126a10442313154546869732069732074686520636f6e74656e742e58406520bbaf2081d7e0ed0f95f76eb0" +
            "733d667005f7467cec4b87b9381a6ba1ede8e00df29f32a37230f39a842a54821fdd223092819d7728efb9d3a0080b75" +
            "380b",
        "",
        "846a5369676e61747572653145a2012603004054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "ecdsa-examples/ecdsa-sig-01", mustFail = false,
        "d28445a201260300a10442313154546869732069732074686520636f6e74656e742e58406520bbaf2081d7e0ed0f95f7" +
            "6eb0733d667005f7467cec4b87b9381a6ba1ede8e00df29f32a37230f39a842a54821fdd223092819d7728efb9d3a008" +
            "0b75380b",
        "",
        "846a5369676e61747572653145a2012603004054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "ecdsa-examples/ecdsa-sig-02", mustFail = false,
        "d28444a1013822a104445033383454546869732069732074686520636f6e74656e742e58605f150abd1c7d25b32065a1" +
            "4e05d6cb1f665d10769ff455ea9a2e0adab5de63838db257f0949c41e13330e110eba7b912f34e1546fb1366a2568faa" +
            "91ec3e6c8d42f4a67a0edf731d88c9aead52258b2e2c4740ef614f02e9d91e9b7b59622a3c",
        "",
        "846a5369676e61747572653144a10138224054546869732069732074686520636f6e74656e742e",
        "a4010220022158309132723f6292b010619dbe248d698c17b58756c639e7150f81bee4eb8ac37236ad0a1a19d67be32a" +
            "66263e1e524d129c22583098cd3078c554d832ac603c4326410ff61662459b41f1f3df5dbcc83598ff7c5ed8411ca735" +
            "679d1c4cb3009397d9ef2c",
        "a24dcdabdec05e5a44bac3bb8c8cb51590139413fd3cd45e314ec359b90b439754f74b271eeb875438c43e6b55d1f4e8",
        "",
    ),
    CoseExample(
        "ecdsa-examples/ecdsa-sig-03", mustFail = false,
        "d28444a1013823a104581e62696c626f2e62616767696e7340686f626269746f6e2e6578616d706c6554546869732069" +
            "732074686520636f6e74656e742e588401664dd6962091b5100d6e1833d503539330ec2bc8fd3e8996950ce9f70259d9" +
            "a30f73794f603b0d3e7c5e9c4c2a57e10211f76e79df8ffd1b79d7ef5b9fa7da109001965fa2d37e093bb13c040399c4" +
            "67b3b9908c09db2b0f1f4996fe07bb02aaa121a8e1c671f3f997ade7d651081017057bd3a8a5fbf394972ea71cfdc15e" +
            "6f8fe2e1",
        "",
        "846a5369676e61747572653144a10138234054546869732069732074686520636f6e74656e742e",
        "a4010220032158420072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bb" +
            "d0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad22584201dca6947bce88bc5790485ac97427342bc35f" +
            "887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475",
        "00085138ddabf5ca975f5860f91a08e91d6d5f9a76ad4018766a476680b55cd339e8ab6c72b5facdb2a2a50ac25bd086" +
            "647dd3e2e6e99e84ca2c3609fdf177feb26d",
        "",
    ),
    CoseExample(
        "ecdsa-examples/ecdsa-sig-04", mustFail = false,
        "d28444a1013823a10442313154546869732069732074686520636f6e74656e742e5840eb18b84ed674284e5ed861c394" +
            "3e101bed5db9f560c0f0292b34362990d1c59b10df7946cbc6ca3dcbd6c17a6dd1d711f50337baa6b4fcfae0efc70e52" +
            "c1de0f",
        "",
        "846a5369676e61747572653144a10138234054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
    CoseExample(
        "eddsa-examples/eddsa-sig-01", mustFail = false,
        "d28445a201270300a10442313154546869732069732074686520636f6e74656e742e58407142fd2ff96d56db85bee905" +
            "a76ba1d0b7321a95c8c4d3607c5781932b7afb8711497dfa751bf40b58b3bcc32300b1487f3db34085eef013bf08f4a4" +
            "4d6fef0d",
        "",
        "846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e",
        "a301012006215820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "",
    ),
    CoseExample(
        "eddsa-examples/eddsa-sig-02", mustFail = false,
        "d28443a10127a10445656434343854546869732069732074686520636f6e74656e742e5872988240a3a2f189bd486de1" +
            "4aa77f54686c576a09f2e7ed9bae910df9139c2ac3be7c27b7e10a20fa17c9d57d3510a2cf1f634bc0345ab9be008498" +
            "42171d1e9e98b2674c0e38bfcf6c557a1692b01b71015a47ac9f7748840cad1da80cbb5b349309febb912672b377c8b2" +
            "072af1598b3700",
        "",
        "846a5369676e61747572653143a101274054546869732069732074686520636f6e74656e742e",
        "a3010120072158395fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c706" +
            "1bd6783df1e50f6cd1fa1abeafe8256180",
        "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f" +
            "032e7549a20098f95b",
        "",
    ),
    CoseExample(
        "RFC8152/Appendix_C_2_1", mustFail = false,
        "d28443a10126a10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c465ab05aac34cc" +
            "6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345ca" +
            "cb36",
        "",
        "846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e",
        "a401022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82d" +
            "c1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        "57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3",
        "",
    ),
)

internal val MAC0_EXAMPLES: List<CoseExample> = listOf(
    CoseExample(
        "mac0-tests/HMac-01", mustFail = false,
        "d18443a10105a054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee49018d244c824772f2" +
            "23ad4f935293f1789fc3a08d8c58",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-pass-01", mustFail = false,
        "d18441a0a1010554546869732069732074686520636f6e74656e742e5820176dce14c1e57430c13658233f41dc89aa4f" +
            "a0ff9b8783f23b0ef51ca6b026bc",
        "",
        "84644d414330404054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-pass-02", mustFail = false,
        "d18440a1010554546869732069732074686520636f6e74656e742e58200fecaec59bb46cc8a488aaca4b205e322dd526" +
            "96b75a45768d3c302dd4bae2f7",
        "ff00ee11dd22cc33bb44aa559966",
        "84644d414330404eff00ee11dd22cc33bb44aa55996654546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-pass-03", mustFail = false,
        "8440a1010554546869732069732074686520636f6e74656e742e5820176dce14c1e57430c13658233f41dc89aa4fa0ff" +
            "9b8783f23b0ef51ca6b026bc",
        "",
        "84644d414330404054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-fail-01", mustFail = true,
        "d903e08443a10105a054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee49018d244c8247" +
            "72f223ad4f935293f1789fc3a08d8c58",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-fail-02", mustFail = true,
        "d18443a10105a054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee49018d244c824772f2" +
            "23ad4f935293f1789fc3a08d8c59",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-fail-03", mustFail = true,
        "d18445a1013903e6a054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee49018d244c8247" +
            "72f223ad4f935293f1789fc3a08d8c58",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-fail-04", mustFail = true,
        "d1844aa10167556e6b6e6f776ea054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee4901" +
            "8d244c824772f223ad4f935293f1789fc3a08d8c58",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-fail-06", mustFail = true,
        "d18445a201050300a054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee49018d244c8247" +
            "72f223ad4f935293f1789fc3a08d8c58",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "mac0-tests/mac-fail-07", mustFail = true,
        "d18443a10105a054546869732069732074686520636f6e74656e742e5820bb9e11ef2bd673f766a398d4e3fad78e0f0b" +
            "e2806bf73fb647471e40b3d98734",
        "",
        "84644d41433045a2010503004054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "hmac-examples/HMac-enc-01", mustFail = false,
        "d18443a10105a054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee49018d244c824772f2" +
            "23ad4f935293f1789fc3a08d8c58",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "hmac-examples/HMac-enc-02", mustFail = false,
        "d18443a10106a054546869732069732074686520636f6e74656e742e5830998d26c6459aaeecf44ed20ce00c8ccedf0a" +
            "1f3d22a92fc05db08c5aeb1cb594caaf5a5c5e2e9d01cce7e77a93aa8c62",
        "",
        "84644d41433043a101064054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c42718800112233778899aa2122232425262728",
        "",
        "",
    ),
    CoseExample(
        "hmac-examples/HMac-enc-03", mustFail = false,
        "d18443a10107a054546869732069732074686520636f6e74656e742e58404a555bf971f7c1891d9ddf304a1a132e2d6f" +
            "817449474d813e6d04d65962bed8bba70c17e1f5308fa39962959a4b9b8d7da8e6d849b209dcd3e98cc0f11eddf2",
        "",
        "84644d41433043a101074054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c42718800112233778899aa2122232425262728" +
            "aabbccddeeffa5a6a7a8a9a0b1b2b3b4",
        "",
        "",
    ),
    CoseExample(
        "hmac-examples/HMac-enc-04", mustFail = true,
        "d18443a10105a054546869732069732074686520636f6e74656e742e5820a1a848d3471f9d61ee49018d244c824772f2" +
            "23ad4f935293f1789fc3a08d8c59",
        "",
        "84644d41433043a101054054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "hmac-examples/HMac-enc-05", mustFail = false,
        "d18443a10104a054546869732069732074686520636f6e74656e742e4811f9e357975fb849",
        "",
        "84644d41433043a101044054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
    CoseExample(
        "RFC8152/Appendix_C_6_1", mustFail = false,
        "d18443a1010fa054546869732069732074686520636f6e74656e742e48726043745027214f",
        "",
        "84644d41433043a1010f4054546869732069732074686520636f6e74656e742e",
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
        "",
        "",
    ),
)

internal val ENCRYPT0_EXAMPLES: List<CoseExample> = listOf(
    CoseExample(
        "encrypted-tests/aes-gcm-01", mustFail = false,
        "d08343a10101a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b162e2c0356" +
            "8b41f57c3cc16f9166250a",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-pass-01", mustFail = false,
        "d08341a0a20101054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b24bee54aa5" +
            "d797c8dc845929acaa47ef",
        "",
        "8368456e6372797074304040",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-pass-02", mustFail = false,
        "d08343a10101a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b1dc3a14388" +
            "0ca2883a5630da08ae1e6e",
        "0011bbcc22dd4455dd220099",
        "8368456e63727970743043a101014c0011bbcc22dd4455dd220099",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-pass-03", mustFail = false,
        "8340a20101054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b24bee54aa5d797" +
            "c8dc845929acaa47ef",
        "",
        "8368456e6372797074304040",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-fail-01", mustFail = true,
        "d903e38343a10101a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b162e2c" +
            "03568b41f57c3cc16f9166250a",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-fail-02", mustFail = true,
        "d08343a10101a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b162e2c0356" +
            "8b41f57c3cc16f9166250b",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-fail-03", mustFail = true,
        "d08345a1013903e6a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b162e2c" +
            "03568b41f57c3cc16f9166250a",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-fail-04", mustFail = true,
        "d0834aa10167556e6b6e6f776ea1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867" +
            "374b162e2c03568b41f57c3cc16f9166250a",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-fail-06", mustFail = true,
        "d08345a201010300a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b162e2c" +
            "03568b41f57c3cc16f9166250a",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "encrypted-tests/enc-fail-07", mustFail = true,
        "d08343a10101a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b555cdb5057" +
            "38821cdb1ec4d9261dc123",
        "",
        "8368456e63727970743045a20101030040",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "aes-gcm-examples/aes-gcm-enc-01", mustFail = false,
        "d08343a10101a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b162e2c0356" +
            "8b41f57c3cc16f9166250a",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "aes-gcm-examples/aes-gcm-enc-02", mustFail = false,
        "d08343a10102a1054c02d1f7e6f26c43d4868d87ce5824134d3b9223a00c1552c77585c157f467f295919d530fbe21f7" +
            "689ab3cd4d18ffe8e17ceb",
        "",
        "8368456e63727970743043a1010240",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f01f2e3d4c5b6a7988",
        "",
        "",
    ),
    CoseExample(
        "aes-gcm-examples/aes-gcm-enc-03", mustFail = false,
        "d08343a10103a1054c02d1f7e6f26c43d4868d87ce58249d64a5a59a3b04867dccf6b8ef82f7d1a3b25ef84eca2bc5d7" +
            "593a96e943859a9cc24ad3",
        "",
        "8368456e63727970743043a1010340",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f01f2e3d4c5b6a798897a6b5c4d3e2f100",
        "",
        "",
    ),
    CoseExample(
        "aes-gcm-examples/aes-gcm-enc-04", mustFail = true,
        "d08343a10101a1054c02d1f7e6f26c43d4868d87ce582460973a94bb2898009ee52ecfd9ab1dd25867374b162e2c0356" +
            "8b41f57c3cc16f9166250b",
        "",
        "8368456e63727970743043a1010140",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-01", mustFail = false,
        "d08343a1010aa1054d89f52f65a1c580933b5261a72f581c6899da0a132bd2d2b9b10915743ee1f7b92a4680e7c51bdb" +
            "c1b320ea",
        "",
        "8368456e63727970743043a1010a40",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-02", mustFail = false,
        "d08344a101181ea1054d89f52f65a1c580933b5261a72f58246899da0a132bd2d2b9b10915743ee1f7b92a4680903f2c" +
            "00d37e14d4ebdc7ef2c03cf5a9",
        "",
        "8368456e63727970743044a101181e40",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-03", mustFail = false,
        "d08343a1010ca1054789f52f65a1c580581c191bd858dec79fc11da3428bdfa446ac240d591ffcf91eeb8035f87a",
        "",
        "8368456e63727970743043a1010c40",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-04", mustFail = false,
        "d08344a1011820a1054789f52f65a1c5805824191bd858dec79fc11da3428bdfa446ac240d591f3965fa7ca156fe666b" +
            "c262807df0ee99",
        "",
        "8368456e63727970743044a101182040",
        "849b57219dae48de646d07dbb533566e",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-05", mustFail = false,
        "d08343a1010ba1054d89f52f65a1c580933b5261a72f581c28b3bddff844a736c5f0ee0f8c691fd0b7adf9173140cb62" +
            "1df47c2f",
        "",
        "8368456e63727970743043a1010b40",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f01f2e3d4c5b6a798897a6b5c4d3e2f100",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-06", mustFail = false,
        "d08344a101181fa1054d89f52f65a1c580933b5261a72f582428b3bddff844a736c5f0ee0f8c691fd0b7adf917b0cfa0" +
            "d187c769a4ba100372a585bccc",
        "",
        "8368456e63727970743044a101181f40",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f01f2e3d4c5b6a798897a6b5c4d3e2f100",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-07", mustFail = false,
        "d08343a1010da1054789f52f65a1c580581c721908d60812806f2660054238e931adb575771e9bc42ff530baeb00",
        "",
        "8368456e63727970743043a1010d40",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f01f2e3d4c5b6a798897a6b5c4d3e2f100",
        "",
        "",
    ),
    CoseExample(
        "aes-ccm-examples/aes-ccm-enc-08", mustFail = false,
        "d08344a1011821a1054789f52f65a1c5805824721908d60812806f2660054238e931adb575771e723c6ffd415a07cdb9" +
            "fa9ceecc6c81fc",
        "",
        "8368456e63727970743044a101182140",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f01f2e3d4c5b6a798897a6b5c4d3e2f100",
        "",
        "",
    ),
    CoseExample(
        "RFC8152/Appendix_C_4_1", mustFail = false,
        "d08343a1010aa1054d89f52f65a1c580933b5261a78c581c5974e1b99a3a4cc09a659aa2e9e7fff161d38ce71cb45ce4" +
            "60ffb569",
        "",
        "8368456e63727970743043a1010a40",
        "849b5786457c1491be3a76dcea6c4271",
        "",
        "",
    ),
    CoseExample(
        "RFC8152/Appendix_C_4_2", mustFail = false,
        "d08343a1010aa1064261a7581c252a8911d465c125b6764739700f0141ed09192de139e053bd09abca",
        "",
        "8368456e63727970743043a1010a40",
        "849b5786457c1491be3a76dcea6c4271",
        "",
        "89f52f65a1c580930000000000",
    ),
)
