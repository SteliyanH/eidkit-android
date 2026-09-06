/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.transport.wrappers

import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportWrapper
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU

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

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 2 — the 61xx chain is ported behind a byte-parity harness")

    public companion object {
        /**
         * Enough for any real chained read and small enough to fail in a second
         * rather than in a minute. Not card knowledge: an exchange count, not a
         * card constant.
         */
        public const val defaultMaxExchanges: Int = 256
    }
}
