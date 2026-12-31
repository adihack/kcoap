package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.OptionSet

/**
 * The critical options that must be treated as unrecognized (RFC 7252 §5.4.1): not in [recognized], outside their
 * registered length (§5.4.3), a string that is no UTF-8 (§3.2), or repeated although not repeatable (§5.4.5, every
 * occurrence after the first). Values of the ones that pass can be read without a failure, so this runs before
 * anything reads a critical option of a peer.
 *
 * The server answers such a request with 4.02 or rejects it, and the client rejects such a response. For a response
 * only §5.4.1 is a requirement. The value and the repeats are robustness: a caller gets a [CoapException] for a value
 * the client could not read. Elective options never count; the typed properties of [OptionSet] ignore a malformed one.
 */
internal fun OptionSet.unrecognizedCritical(recognized: Set<Int>): List<CoapOption> =
    unrecognizedCritical(recognized::contains)

/** Like [unrecognizedCritical] of a set, where [isRecognized] says it of an option's number. */
internal fun OptionSet.unrecognizedCritical(isRecognized: (Int) -> Boolean): List<CoapOption> {
    val seen = HashSet<Int>()
    return filter { option ->
        val isIllegalRepeat = !seen.add(option.number) && option.definition?.repeatable == false
        val isCritical = option.number % 2 == 1
        isCritical && (!isRecognized(option.number) || !option.isWellFormed || isIllegalRepeat)
    }
}
