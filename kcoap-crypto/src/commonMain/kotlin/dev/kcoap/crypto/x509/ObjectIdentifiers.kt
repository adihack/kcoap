package dev.kcoap.crypto.x509

import dev.kcoap.common.toHex

/**
 * The content of a DER OBJECT IDENTIFIER (X.690 §8.19) for [dotted], such as `2.5.4.3`, in the form of
 * [DerReader.readObjectIdentifier]. An arc may have any length, as the one of a UUID under `2.25` has.
 *
 * @throws IllegalArgumentException when [dotted] is no object identifier, or not written in the one usual way.
 */
internal fun objectIdentifierOf(dotted: String): String {
    val arcs = dotted.split('.')
    require(arcs.size >= 2 && arcs.all(::isNumber)) { "Not an object identifier: $dotted" }
    // X.660 §7.6: the first is 0, 1 or 2, and below 0 and 1 there are 40 each, since both share the first number.
    val root = listOf("0", "1", "2").indexOf(arcs[0])
    val isBelowRoot = root == 2 || (arcs[1].length <= 2 && arcs[1].toInt() < 40)
    require(root >= 0 && isBelowRoot) { "Not an object identifier: $dotted" }
    val numbers = listOf(plus(arcs[1], 40 * root)) + arcs.drop(2)
    return numbers.fold(ByteArray(0)) { content, number -> content + inBase128(number) }.toHex()
}

private fun isNumber(arc: String): Boolean =
    arc.isNotEmpty() && arc.all { it in '0'..'9' } && (arc.length == 1 || arc[0] != '0')

/** The sum of the decimal number [decimal] and [addend]. */
private fun plus(decimal: String, addend: Int): String {
    val digits = ArrayDeque<Char>()
    var carry = addend
    for (digit in decimal.reversed()) {
        val sum = digit.digitToInt() + carry
        digits.addFirst((sum % 10).digitToChar())
        carry = sum / 10
    }
    return (if (carry == 0) "" else "$carry") + digits.joinToString("")
}

/** The decimal number [decimal] in groups of 7 bits, the highest first, all but the last with the top bit set. */
private fun inBase128(decimal: String): ByteArray {
    val groups = ArrayDeque<Byte>()
    var rest = decimal
    do {
        var remainder = 0
        val quotient = StringBuilder()
        for (digit in rest) {
            val value = remainder * 10 + digit.digitToInt()
            if (quotient.isNotEmpty() || value >= 128) quotient.append((value / 128).digitToChar())
            remainder = value % 128
        }
        groups.addFirst((if (groups.isEmpty()) remainder else remainder or 0x80).toByte())
        rest = quotient.toString()
    } while (rest.isNotEmpty())
    return groups.toByteArray()
}
