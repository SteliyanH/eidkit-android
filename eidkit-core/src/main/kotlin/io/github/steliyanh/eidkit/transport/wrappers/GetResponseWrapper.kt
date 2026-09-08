/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport.wrappers

import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.core.error
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportWrapper
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import java.io.ByteArrayOutputStream

/**
 * Follows the 61xx "more data available" chain.
 *
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 6: both predecessors handled
 * this, consistently, and implemented it twice. Here it is written once.
 *
 * THE CHAIN IS BOUNDED, AND THE CAP LIVES IN THE LIBRARY. A card that keeps
 * answering "more data available" forever cannot hang a read: the wrapper
 * abandons the chain and throws `TransportError.GetResponseChainTooLong`. The
 * cap is not left to the caller because a contactless session's own timeout is a
 * property of one platform, and this library has a twin that speaks to USB
 * readers with no such timeout — which is to say, THIS platform is the one where
 * an unbounded loop actually never ends.
 *
 * THREAD SAFETY: nothing owed. Both properties are `val`.
 *
 * @param maxExchanges the bound. Exceeding it is
 *   `TransportError.GetResponseChainTooLong`.
 */
public class GetResponseWrapper(override val base: CardTransport, public val maxExchanges: Int = defaultMaxExchanges) :
    CardTransportWrapper {

    /**
     * Issues GET RESPONSE until the card stops asking, or until [maxExchanges]
     * of them have gone out.
     *
     * THE BOUND IS COUNTED IN GET RESPONSES, NOT IN TOTAL EXCHANGES. The
     * command the caller gave is not one of them; a wrapper built with a bound
     * of eight sends the original plus at most eight follow-ups, and the ninth
     * request is the one that never happens.
     *
     * THE STATUS WORD RETURNED IS THE LAST ONE THE CARD GAVE, not a synthesised
     * success. A card is free to end a chain with a failure, and a wrapper that
     * rewrote it to 9000 because it had collected some bytes would be deciding
     * that a status word is not an error — which is the one thing a transport
     * must never do.
     *
     * @throws io.github.steliyanh.eidkit.core.TransportError.GetResponseChainTooLong when
     *   the card asks for another exchange after the bound is reached.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        var response = base.transceive(command)
        if (!response.statusWord.hasMoreDataAvailable) {
            return response
        }

        val accumulated = ByteArrayOutputStream()
        accumulated.write(response.data)
        var exchanges = 0

        while (response.statusWord.hasMoreDataAvailable) {
            if (exchanges >= maxExchanges) {
                Log.transport.error(
                    "the card asked for more data $exchanges times without finishing; abandoning the read",
                )
                throw TransportError.GetResponseChainTooLong(exchanges)
            }
            exchanges += 1

            // The card's SW2 says how many bytes are still waiting, and is what
            // the follow-up asks for.
            // spec-cite ISO 7816-4 §7.6.1 — GET RESPONSE, INS 0xC0, issued in
            // the interindustry class. Generic to every ISO 7816 card; nothing
            // on this line is knowledge of any particular one.
            val getResponse = CommandAPDU(
                cla = INTERINDUSTRY_CLASS,
                ins = GET_RESPONSE_INSTRUCTION,
                p1 = 0,
                p2 = 0,
                data = null,
                le = response.sw2.toInt() and 0xFF,
            )
            response = base.transceive(getResponse)
            accumulated.write(response.data)
            Log.transport.debug {
                "GET RESPONSE: ${accumulated.size()} bytes accumulated after $exchanges exchanges"
            }
        }
        return ResponseAPDU(accumulated.toByteArray(), response.statusWord)
    }

    public companion object {
        /**
         * GET RESPONSE.
         *
         * spec-cite ISO 7816-4 §7.6.1 — the instruction byte the standard
         * assigns to GET RESPONSE, and the interindustry class it is sent in.
         * Published protocol, not card knowledge.
         */
        private const val GET_RESPONSE_INSTRUCTION: Byte = 0xC0.toByte()
        private const val INTERINDUSTRY_CLASS: Byte = 0x00

        /**
         * Enough for any real chained read and small enough to fail in a second
         * rather than in a minute. Not card knowledge: an exchange count, not a
         * card constant.
         */
        public const val defaultMaxExchanges: Int = 256
    }
}
