/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport.wrappers

import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportWrapper
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU

/**
 * Retries a command with the length the card asked for after a 6Cxx.
 *
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 5 — NEITHER predecessor handled
 * this. Both decoded the status word into a string and threw. ISO 7816-4 says to
 * retry with the returned length, and this is where that happens, once, for both
 * platforms.
 *
 * THREAD SAFETY: nothing owed. It stores only [base].
 */
public class WrongLengthRetryWrapper(override val base: CardTransport) : CardTransportWrapper {

    /**
     * SINGLE-SHOT, AND THE WORD IS LOAD-BEARING.
     *
     * ISO 7816-4 §5.3.4 prescribes ONE retry with the length the card returned.
     * The retry's own answer is returned to the caller whatever it is — so a
     * card that answers 6Cxx a second time SURFACES, to be mapped by the status
     * word table, instead of driving a loop that renegotiates lengths with a
     * card that has already shown it will not agree. A `while` here would be
     * indistinguishable from correct on every working card and would hang on a
     * broken one, which is the same shape of defect the 61xx bound exists for.
     *
     * TWO COMMANDS CANNOT BE CORRECTED AND ARE PASSED STRAIGHT THROUGH:
     *
     *  * one with NO Le field at all — a bare SELECT, say. There is no expected
     *    length to replace, so "resend with the length the card asked for" has
     *    nothing to act on, and inventing an Le would send the card a command
     *    of a different ISO case than the one the caller wrote.
     *  * one carrying `rawEncoding` — it came from secure messaging with a
     *    checksum over exactly those bytes. Rebuilding it from parsed fields
     *    would break the checksum it is carrying.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        val response = base.transceive(command)
        if (!response.statusWord.indicatesWrongLength || command.rawEncoding != null || command.le == null) {
            return response
        }

        // SW2 carries the length the card will accept.
        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, "wrong Le, use xx instead". A
        // zero means the maximum the short form can express, exactly as it does
        // in an Le field.
        val corrected = response.sw2.toInt() and 0xFF
        val retryLength = if (corrected == 0) SHORT_FORM_MAXIMUM_LE else corrected
        Log.transport.debug { "the card refused the expected length; retrying once with Le $retryLength" }

        return base.transceive(
            CommandAPDU(
                cla = command.cla,
                ins = command.ins,
                p1 = command.p1,
                p2 = command.p2,
                data = command.data,
                le = retryLength,
            ),
        )
    }

    private companion object {
        /**
         * spec-cite ISO 7816-4 §5.1 — the short Le ceiling, which a returned
         * length of zero means. Generic to every ISO 7816 card.
         */
        const val SHORT_FORM_MAXIMUM_LE = 256
    }
}
