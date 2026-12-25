// Generated from the text of RFC 7252, 7641, 7959 and 8323 by tools/gen_coap_vectors.py. Do not edit by hand.
package dev.kcoap.coap.vectors

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessageType

internal enum class Framing { UDP, TCP, WEB_SOCKET }

/** A message an RFC gives as an example: its bytes and its fields. Option values, tokens and payloads are hex. */
internal class MessageExample(
    val name: String,
    val framing: Framing,
    val encoded: String,
    val type: CoapMessageType?,
    val messageId: Int?,
    val code: CoapCode,
    val token: String,
    val options: List<Pair<Int, String>>,
    val payload: String,
)

/** RFC 7252 Appendix A, RFC 7959 §3.4, RFC 7641 Appendix A, RFC 8323 §3.2, §5.7 and Appendix A. */
internal val MESSAGE_EXAMPLES: List<MessageExample> = listOf(
    MessageExample("RFC 7252 Figure 16, message 1", Framing.UDP, "40017d34bb74656d7065726174757265", CoapMessageType.CON, 0x7d34, CoapCode.of(0, 1), "", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 16, message 2", Framing.UDP, "60457d34ff32322e332043", CoapMessageType.ACK, 0x7d34, CoapCode.of(2, 5), "", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 17, message 1", Framing.UDP, "41017d3520bb74656d7065726174757265", CoapMessageType.CON, 0x7d35, CoapCode.of(0, 1), "20", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 17, message 2", Framing.UDP, "61457d3520ff32322e332043", CoapMessageType.ACK, 0x7d35, CoapCode.of(2, 5), "20", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 18, message 1", Framing.UDP, "41017d3631bb74656d7065726174757265", CoapMessageType.CON, 0x7d36, CoapCode.of(0, 1), "31", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 18, message 2", Framing.UDP, "41017d3631bb74656d7065726174757265", CoapMessageType.CON, 0x7d36, CoapCode.of(0, 1), "31", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 18, message 3", Framing.UDP, "61457d3631ff32322e332043", CoapMessageType.ACK, 0x7d36, CoapCode.of(2, 5), "31", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 19, message 1", Framing.UDP, "41017d3742bb74656d7065726174757265", CoapMessageType.CON, 0x7d37, CoapCode.of(0, 1), "42", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 19, message 2", Framing.UDP, "61457d3742ff32322e332043", CoapMessageType.ACK, 0x7d37, CoapCode.of(2, 5), "42", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 19, message 3", Framing.UDP, "41017d3742bb74656d7065726174757265", CoapMessageType.CON, 0x7d37, CoapCode.of(0, 1), "42", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 19, message 4", Framing.UDP, "61457d3742ff32322e332043", CoapMessageType.ACK, 0x7d37, CoapCode.of(2, 5), "42", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 20, message 1", Framing.UDP, "41017d3853bb74656d7065726174757265", CoapMessageType.CON, 0x7d38, CoapCode.of(0, 1), "53", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 20, message 2", Framing.UDP, "60007d38", CoapMessageType.ACK, 0x7d38, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7252 Figure 20, message 3", Framing.UDP, "4145ad7b53ff32322e332043", CoapMessageType.CON, 0xad7b, CoapCode.of(2, 5), "53", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 20, message 4", Framing.UDP, "6000ad7b", CoapMessageType.ACK, 0xad7b, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7252 Figure 21, message 1", Framing.UDP, "41017d3964bb74656d7065726174757265", CoapMessageType.CON, 0x7d39, CoapCode.of(0, 1), "64", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 21, message 2", Framing.UDP, "60007d39", CoapMessageType.ACK, 0x7d39, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7252 Figure 21, message 3", Framing.UDP, "4145ad7c64ff32322e332043", CoapMessageType.CON, 0xad7c, CoapCode.of(2, 5), "64", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 21, message 4", Framing.UDP, "7000ad7c", CoapMessageType.RST, 0xad7c, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7252 Figure 22, message 1", Framing.UDP, "51017d4075bb74656d7065726174757265", CoapMessageType.NON, 0x7d40, CoapCode.of(0, 1), "75", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 22, message 2", Framing.UDP, "5145ad7d75ff32322e332043", CoapMessageType.NON, 0xad7d, CoapCode.of(2, 5), "75", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 23, message 1", Framing.UDP, "51017d4186bb74656d7065726174757265", CoapMessageType.NON, 0x7d41, CoapCode.of(0, 1), "86", listOf(11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7252 Figure 23, message 2", Framing.UDP, "514560b186ff32322e332043", CoapMessageType.NON, 0x60b1, CoapCode.of(2, 5), "86", emptyList(), "32322e332043"),
    MessageExample("RFC 7252 Figure 23, message 3", Framing.UDP, "514501a086ff32302e392043", CoapMessageType.NON, 0x01a0, CoapCode.of(2, 5), "86", emptyList(), "32302e392043"),
    MessageExample("RFC 7252 Figure 23, message 4", Framing.UDP, "5184952a86", CoapMessageType.NON, 0x952a, CoapCode.of(4, 4), "86", emptyList(), ""),
    MessageExample("RFC 7959 Figure 12, message 1", Framing.UDP, "41011636fb605b7374617475732d69636f6e", CoapMessageType.CON, 0x1636, CoapCode.of(0, 1), "fb", listOf(6 to "", 11 to "7374617475732d69636f6e"), ""),
    MessageExample("RFC 7959 Figure 12, message 2", Framing.UDP, "61451636fb446f00f38e22f38ed1040bff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f", CoapMessageType.ACK, 0x1636, CoapCode.of(2, 5), "fb", listOf(4 to "6f00f38e", 6 to "f38e", 23 to "0b"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"),
    MessageExample("RFC 7959 Figure 12, message 3", Framing.UDP, "4145af9cfb446f00f39222f392d1040bff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f", CoapMessageType.CON, 0xaf9c, CoapCode.of(2, 5), "fb", listOf(4 to "6f00f392", 6 to "f392", 23 to "0b"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"),
    MessageExample("RFC 7959 Figure 12, message 4", Framing.UDP, "6000af9c", CoapMessageType.ACK, 0xaf9c, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7959 Figure 12, message 5", Framing.UDP, "41011637fcbb7374617475732d69636f6ec113", CoapMessageType.CON, 0x1637, CoapCode.of(0, 1), "fc", listOf(11 to "7374617475732d69636f6e", 23 to "13"), ""),
    MessageExample("RFC 7959 Figure 12, message 6", Framing.UDP, "61451637fc446f00f392d1061bff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f", CoapMessageType.ACK, 0x1637, CoapCode.of(2, 5), "fc", listOf(4 to "6f00f392", 23 to "1b"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"),
    MessageExample("RFC 7959 Figure 12, message 7", Framing.UDP, "41011638fcbb7374617475732d69636f6ec123", CoapMessageType.CON, 0x1638, CoapCode.of(0, 1), "fc", listOf(11 to "7374617475732d69636f6e", 23 to "23"), ""),
    MessageExample("RFC 7959 Figure 12, message 8", Framing.UDP, "61451638fc446f00f392d10623ff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334", CoapMessageType.ACK, 0x1638, CoapCode.of(2, 5), "fc", listOf(4 to "6f00f392", 23 to "23"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334"),
    MessageExample("RFC 7959 Figure 13, message 1", Framing.UDP, "41011636fb605b7374617475732d69636f6ec102", CoapMessageType.CON, 0x1636, CoapCode.of(0, 1), "fb", listOf(6 to "", 11 to "7374617475732d69636f6e", 23 to "02"), ""),
    MessageExample("RFC 7959 Figure 13, message 2", Framing.UDP, "61451636fb446f00f38e22f38e813c910aff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", CoapMessageType.ACK, 0x1636, CoapCode.of(2, 5), "fb", listOf(4 to "6f00f38e", 6 to "f38e", 14 to "3c", 23 to "0a"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"),
    MessageExample("RFC 7959 Figure 13, message 3", Framing.UDP, "4145af9cfb446f00f39222f392d1040aff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", CoapMessageType.CON, 0xaf9c, CoapCode.of(2, 5), "fb", listOf(4 to "6f00f392", 6 to "f392", 23 to "0a"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"),
    MessageExample("RFC 7959 Figure 13, message 4", Framing.UDP, "6000af9c", CoapMessageType.ACK, 0xaf9c, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7959 Figure 13, message 5", Framing.UDP, "41011637fcbb7374617475732d69636f6ec112", CoapMessageType.CON, 0x1637, CoapCode.of(0, 1), "fc", listOf(11 to "7374617475732d69636f6e", 23 to "12"), ""),
    MessageExample("RFC 7959 Figure 13, message 6", Framing.UDP, "61451637fc446f00f392d1061aff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", CoapMessageType.ACK, 0x1637, CoapCode.of(2, 5), "fc", listOf(4 to "6f00f392", 23 to "1a"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"),
    MessageExample("RFC 7959 Figure 13, message 7", Framing.UDP, "41011638fcbb7374617475732d69636f6ec142", CoapMessageType.CON, 0x1638, CoapCode.of(0, 1), "fc", listOf(11 to "7374617475732d69636f6e", 23 to "42"), ""),
    MessageExample("RFC 7959 Figure 13, message 8", Framing.UDP, "61451638fc446f00f392d10642ff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334", CoapMessageType.ACK, 0x1638, CoapCode.of(2, 5), "fc", listOf(4 to "6f00f392", 23 to "42"), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334"),
    MessageExample("RFC 7641 Figure 3, message 1", Framing.UDP, "410116334a605b74656d7065726174757265", CoapMessageType.CON, 0x1633, CoapCode.of(0, 1), "4a", listOf(6 to "", 11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7641 Figure 3, message 2", Framing.UDP, "614516334a6109810fff31382e352043656c", CoapMessageType.ACK, 0x1633, CoapCode.of(2, 5), "4a", listOf(6 to "09", 14 to "0f"), "31382e352043656c"),
    MessageExample("RFC 7641 Figure 3, message 3", Framing.UDP, "51457b504a6110810fff31392e322043656c", CoapMessageType.NON, 0x7b50, CoapCode.of(2, 5), "4a", listOf(6 to "10", 14 to "0f"), "31392e322043656c"),
    MessageExample("RFC 7641 Figure 4, message 1", Framing.UDP, "51457b514a6119810fff31392e372043656c", CoapMessageType.NON, 0x7b51, CoapCode.of(2, 5), "4a", listOf(6 to "19", 14 to "0f"), "31392e372043656c"),
    MessageExample("RFC 7641 Figure 4, message 2", Framing.UDP, "41011634b2605b74656d7065726174757265", CoapMessageType.CON, 0x1634, CoapCode.of(0, 1), "b2", listOf(6 to "", 11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7641 Figure 4, message 3", Framing.UDP, "61451634b24578797a7a79212c810fff31392e372043656c", CoapMessageType.ACK, 0x1634, CoapCode.of(2, 5), "b2", listOf(4 to "78797a7a79", 6 to "2c", 14 to "0f"), "31392e372043656c"),
    MessageExample("RFC 7641 Figure 5, message 1", Framing.UDP, "41011635f94578797a7a79205b74656d7065726174757265", CoapMessageType.CON, 0x1635, CoapCode.of(0, 1), "f9", listOf(4 to "78797a7a79", 6 to "", 11 to "74656d7065726174757265"), ""),
    MessageExample("RFC 7641 Figure 5, message 2", Framing.UDP, "61451635f9614a810fff32302e302043656c", CoapMessageType.ACK, 0x1635, CoapCode.of(2, 5), "f9", listOf(6 to "4a", 14 to "0f"), "32302e302043656c"),
    MessageExample("RFC 7641 Figure 5, message 3", Framing.UDP, "5143aa0cf94578797a7a792151810f", CoapMessageType.NON, 0xaa0c, CoapCode.of(2, 3), "f9", listOf(4 to "78797a7a79", 6 to "51", 14 to "0f"), ""),
    MessageExample("RFC 7641 Figure 6, message 1", Framing.UDP, "4145aa0ff9615b810fff31392e332043656c", CoapMessageType.CON, 0xaa0f, CoapCode.of(2, 5), "f9", listOf(6 to "5b", 14 to "0f"), "31392e332043656c"),
    MessageExample("RFC 7641 Figure 6, message 2", Framing.UDP, "7000aa0f", CoapMessageType.RST, 0xaa0f, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7641 Figure 7, message 1", Framing.UDP, "41015fb81a3d0173656e736f722e6578616d706c653056737461747573", CoapMessageType.CON, 0x5fb8, CoapCode.of(0, 1), "1a", listOf(3 to "73656e736f722e6578616d706c65", 6 to "", 11 to "737461747573"), ""),
    MessageExample("RFC 7641 Figure 7, message 2", Framing.UDP, "61455fb81a612a813cff7265616479", CoapMessageType.ACK, 0x5fb8, CoapCode.of(2, 5), "1a", listOf(6 to "2a", 14 to "3c"), "7265616479"),
    MessageExample("RFC 7641 Figure 7, message 3", Framing.UDP, "410116339add160f636f61703a2f2f73656e736f722e6578616d706c652f737461747573", CoapMessageType.CON, 0x1633, CoapCode.of(0, 1), "9a", listOf(35 to "636f61703a2f2f73656e736f722e6578616d706c652f737461747573"), ""),
    MessageExample("RFC 7641 Figure 7, message 4", Framing.UDP, "614516339ad10135ff7265616479", CoapMessageType.ACK, 0x1633, CoapCode.of(2, 5), "9a", listOf(14 to "35"), "7265616479"),
    MessageExample("RFC 7641 Figure 7, message 5", Framing.UDP, "410116349bdd160f636f61703a2f2f73656e736f722e6578616d706c652f737461747573", CoapMessageType.CON, 0x1634, CoapCode.of(0, 1), "9b", listOf(35 to "636f61703a2f2f73656e736f722e6578616d706c652f737461747573"), ""),
    MessageExample("RFC 7641 Figure 7, message 6", Framing.UDP, "614516349bd10131ff62757379", CoapMessageType.ACK, 0x1634, CoapCode.of(2, 5), "9b", listOf(14 to "31"), "62757379"),
    MessageExample("RFC 7641 Figure 8, message 1", Framing.UDP, "410116356a60dd100f636f61703a2f2f73656e736f722e6578616d706c652f737461747573", CoapMessageType.CON, 0x1635, CoapCode.of(0, 1), "6a", listOf(6 to "", 35 to "636f61703a2f2f73656e736f722e6578616d706c652f737461747573"), ""),
    MessageExample("RFC 7641 Figure 8, message 2", Framing.UDP, "60001635", CoapMessageType.ACK, 0x1635, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7641 Figure 8, message 3", Framing.UDP, "4101af90aa3d0173656e736f722e6578616d706c653056737461747573", CoapMessageType.CON, 0xaf90, CoapCode.of(0, 1), "aa", listOf(3 to "73656e736f722e6578616d706c65", 6 to "", 11 to "737461747573"), ""),
    MessageExample("RFC 7641 Figure 8, message 4", Framing.UDP, "6145af90aa6143813cff7265616479", CoapMessageType.ACK, 0xaf90, CoapCode.of(2, 5), "aa", listOf(6 to "43", 14 to "3c"), "7265616479"),
    MessageExample("RFC 7641 Figure 8, message 5", Framing.UDP, "4145af946a6243c2813cff7265616479", CoapMessageType.CON, 0xaf94, CoapCode.of(2, 5), "6a", listOf(6 to "43c2", 14 to "3c"), "7265616479"),
    MessageExample("RFC 7641 Figure 8, message 6", Framing.UDP, "6000af94", CoapMessageType.ACK, 0xaf94, CoapCode.of(0, 0), "", emptyList(), ""),
    MessageExample("RFC 7641 Figure 8, message 7", Framing.UDP, "51455a20aa619d813cff62757379", CoapMessageType.NON, 0x5a20, CoapCode.of(2, 5), "aa", listOf(6 to "9d", 14 to "3c"), "62757379"),
    MessageExample("RFC 7641 Figure 8, message 8", Framing.UDP, "5145af9b6a62441c813cff62757379", CoapMessageType.NON, 0xaf9b, CoapCode.of(2, 5), "6a", listOf(6 to "441c", 14 to "3c"), "62757379"),
    MessageExample("RFC 8323 Figure 5", Framing.TCP, "01437f", null, null, CoapCode.of(2, 3), "7f", emptyList(), ""),
    MessageExample("RFC 8323 Figure 11", Framing.TCP, "01e242", null, null, CoapCode.of(7, 2), "42", emptyList(), ""),
    MessageExample("RFC 8323 Figure 12", Framing.TCP, "01e342", null, null, CoapCode.of(7, 3), "42", emptyList(), ""),
    MessageExample("RFC 8323 Figure 17, frame 1", Framing.WEB_SOCKET, "010153b773656e736f72730b74656d706572617475726545753d43656c", null, null, CoapCode.of(0, 1), "53", listOf(11 to "73656e736f7273", 11 to "74656d7065726174757265", 15 to "753d43656c"), ""),
    MessageExample("RFC 8323 Figure 17, frame 2", Framing.WEB_SOCKET, "014553ff32322e332043656c", null, null, CoapCode.of(2, 5), "53", emptyList(), "32322e332043656c"),
    MessageExample("RFC 8323 Figure 18, frame 1", Framing.WEB_SOCKET, "01017ddd1608636f61703a2f2f5b323030313a6462383a3a315d2f", null, null, CoapCode.of(0, 1), "7d", listOf(35 to "636f61703a2f2f5b323030313a6462383a3a315d2f"), ""),
    MessageExample("RFC 8323 Figure 18, frame 2", Framing.WEB_SOCKET, "01457dff7265616479", null, null, CoapCode.of(2, 5), "7d", emptyList(), "7265616479"),
)

/** A URI, and the destination and options (values in hex) that stand for it. */
internal class UriExample(val uri: String, val host: String, val port: Int, val options: List<Pair<Int, String>>)

/** RFC 7252 Appendix B. */
internal val URI_EXAMPLES: List<UriExample> = listOf(
    UriExample("coap://[2001:db8::2:1]/", "2001:db8::2:1", 5683, emptyList()),
    UriExample("coap://example.net/", "2001:db8::2:1", 5683, listOf(3 to "6578616d706c652e6e6574")),
    UriExample("coap://example.net/.well-known/core", "2001:db8::2:1", 5683, listOf(3 to "6578616d706c652e6e6574", 11 to "2e77656c6c2d6b6e6f776e", 11 to "636f7265")),
    UriExample("coap://xn--18j4d.example/%E3%81%93%E3%82%93%E3%81%AB%E3%81%A1%E3%81%AF", "2001:db8::2:1", 5683, listOf(3 to "786e2d2d31386a34642e6578616d706c65", 11 to "e38193e38293e381abe381a1e381af")),
    UriExample("coap://198.51.100.1:61616//%2F//?%2F%2F&?%26", "198.51.100.1", 61616, listOf(11 to "", 11 to "2f", 11 to "", 11 to "", 15 to "2f2f", 15 to "3f26")),
)
