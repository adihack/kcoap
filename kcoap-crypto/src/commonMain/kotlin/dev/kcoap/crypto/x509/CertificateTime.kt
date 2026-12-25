package dev.kcoap.crypto.x509

import kotlin.time.Instant

/** The `Time` of a certificate's validity (RFC 5280 §4.1.2.5), in the one encoding each date has. */
internal object CertificateTime {
    /**
     * Reads the next element as a `Time`: UTCTime `YYMMDDHHMMSSZ` for the years 1950 to 2049 and GeneralizedTime
     * `YYYYMMDDHHMMSSZ` from 2050 on, in UTC and with seconds. RFC 5280 §4.1.2.5 allows a certificate nothing else,
     * so a GeneralizedTime before 2050 is malformed too.
     */
    fun read(reader: DerReader): Instant {
        val element = reader.read()
        val text = element.content()
        return when (element.tag) {
            DerReader.UTC_TIME -> {
                ensure(text.size == UTC_TIME_LENGTH) { "A UTCTime must be YYMMDDHHMMSSZ" }
                val year = number(text, 0, 2)
                instant(if (year >= 50) 1900 + year else 2000 + year, text, 2)
            }
            DerReader.GENERALIZED_TIME -> {
                ensure(text.size == GENERALIZED_TIME_LENGTH) { "A GeneralizedTime must be YYYYMMDDHHMMSSZ" }
                val year = number(text, 0, 4)
                ensure(year >= 2050) { "A date before 2050 must be a UTCTime" }
                instant(year, text, 4)
            }
            else -> throw CertificateFormatException("Expected a UTCTime or GeneralizedTime, found tag ${element.tag}")
        }
    }

    /** The instant of `MMDDHHMMSSZ`, which starts at [offset] in [text]. */
    private fun instant(year: Int, text: ByteArray, offset: Int): Instant {
        val month = number(text, offset, 2)
        val day = number(text, offset + 2, 2)
        val hour = number(text, offset + 4, 2)
        val minute = number(text, offset + 6, 2)
        val second = number(text, offset + 8, 2)
        ensure(text[offset + 10] == 'Z'.code.toByte()) { "A certificate's times must be in UTC" }
        ensure(month in 1..12 && day in 1..daysIn(year, month)) { "No such date in a certificate's validity" }
        ensure(hour < 24 && minute < 60 && second < 60) { "No such time in a certificate's validity" }
        val seconds = ((daysSince1970(year, month, day) * 24 + hour) * 60 + minute) * 60 + second
        return Instant.fromEpochSeconds(seconds)
    }

    /** [count] ASCII digits, and nothing a lenient number parser takes, such as a sign or another script's digits. */
    private fun number(text: ByteArray, offset: Int, count: Int): Int {
        var value = 0
        for (i in offset until offset + count) {
            val digit = text[i] - '0'.code
            ensure(digit in 0..9) { "A certificate's times must be digits" }
            value = value * 10 + digit
        }
        return value
    }

    private fun isLeap(year: Int): Boolean = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)

    private fun daysIn(year: Int, month: Int): Int =
        if (month == 2 && isLeap(year)) 29 else DAYS_IN_MONTH[month - 1]

    /** Days from 1970-01-01 to a date of the Gregorian calendar, negative before it. */
    private fun daysSince1970(year: Int, month: Int, day: Int): Long {
        val before = year - 1L
        val daysBeforeYear = before * 365 + before / 4 - before / 100 + before / 400
        val daysBeforeMonth = (1 until month).sumOf { daysIn(year, it) }
        return daysBeforeYear + daysBeforeMonth + day - 1 - DAYS_BEFORE_1970
    }

    private const val UTC_TIME_LENGTH = 13
    private const val GENERALIZED_TIME_LENGTH = 15

    /** Days from 0001-01-01 to 1970-01-01. */
    private const val DAYS_BEFORE_1970 = 719_162L
    private val DAYS_IN_MONTH = intArrayOf(31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
}
