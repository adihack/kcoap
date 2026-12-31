// Generated from the text of RFC 8392 by gen_cose_vectors.py. Do not edit by hand.
package dev.kcoap.cose.vectors

/** The examples of RFC 8392 Appendix A, in hexadecimal. */
internal object Rfc8392Vectors {
    /** A.1: a claims set with all seven claims, the payload of A.3 to A.6. */
    const val CLAIMS: String =
        "a70175636f61703a2f2f61732e6578616d706c652e636f6d02656572696b77037818636f61703a2f2f6c696768742e65" +
        "78616d706c652e636f6d041a5612aeb0051a5610d9f0061a5610d9f007420b71"

    /** A.2.1: the COSE_Key of the 128-bit symmetric key. */
    const val KEY_128: String =
        "a42050231f4c4d4d3051fdc2ec0a3851d5b3830104024c53796d6d6574726963313238030a"

    /** A.2.2: the COSE_Key of the 256-bit symmetric key. */
    const val KEY_256: String =
        "a4205820403697de87af64611c1d32a05dab0fe1fcb715a86ab435f1ec99192d795693880104024c53796d6d65747269" +
        "63323536030a"

    /** A.2.3: the COSE_Key of the P-256 key, private part included. */
    const val KEY_ECDSA: String =
        "a72358206c1382765aec5358f117733d281c1c7bdc39884d04a45a1e6c67c858bc206c1922582060f7f1a780d8a783bf" +
        "b7a2dd6b2796e8128dbbcef9d3d168db9529971a36e7b9215820143329cce7868e416927599cf65a34f3ce2ffda55a7e" +
        "ca69ed8919a394d42f0f2001010202524173796d6d657472696345434453413235360326"

    /** A.3: signed, with the tag of COSE_Sign1. */
    const val SIGNED: String =
        "d28443a10126a104524173796d6d657472696345434453413235365850a70175636f61703a2f2f61732e6578616d706c" +
        "652e636f6d02656572696b77037818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0051a56" +
        "10d9f0061a5610d9f007420b7158405427c1ff28d23fbad1f29c4c7c6a555e601d6fa29f9179bc3d7438bacaca5acd08" +
        "c8d4d4f96131680c429a01f85951ecee743a52b9b63632c57209120e1c9e30"

    /** A.4: with a MAC, and with tag 61 around the tag of COSE_Mac0. */
    const val MACED: String =
        "d83dd18443a10104a1044c53796d6d65747269633235365850a70175636f61703a2f2f61732e6578616d706c652e636f" +
        "6d02656572696b77037818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0051a5610d9f006" +
        "1a5610d9f007420b7148093101ef6d789200"

    /** A.5: encrypted, with the tag of COSE_Encrypt0. */
    const val ENCRYPTED: String =
        "d08343a1010aa2044c53796d6d6574726963313238054d99a0d7846e762c49ffe8a63e0b5858b918a11fd81e438b7f97" +
        "3d9e2e119bcb22424ba0f38a80f27562f400ee1d0d6c0fdb559c02421fd384fc2ebe22d7071378b0ea7428fff157444d" +
        "45f7e6afcda1aae5f6495830c58627087fc5b4974f319a8707a635dd643b"

    /** A.6: SIGNED, encrypted. */
    const val NESTED: String =
        "d08343a1010aa2044c53796d6d6574726963313238054d4a0694c0e69ee6b5956655c7b258b7f6b0914f993de822cc47" +
        "e5e57a188d7960b528a747446fe12f0e7de05650dec74724366763f167a29c002dfd15b34d8993391cf49bc91127f545" +
        "dba8703d66f5b7f1ae91237503d371e6333df9708d78c4fb8a8386c8ff09dc49af768b23179deab78d96490a66d5724f" +
        "b33900c60799d9872fac6da3bdb89043d67c2a05414ce331b5b8f1ed8ff7138f45905db2c4d5bc8045ab372bff142631" +
        "610a7e0f677b7e9b0bc73adefdcee16d9d5d284c616abeab5d8c291ce0"

    /** A.7: with a MAC, and an iat claim of 1443944944.5. */
    const val FRACTIONAL: String =
        "d18443a10104a1044c53796d6d65747269633235364ba106fb41d584367c20000048b8816f34c0542892"
}
