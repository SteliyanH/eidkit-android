/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.transport.wrappers

import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportWrapper
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU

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
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 2 — the 6Cxx retry is ported behind a byte-parity harness")
}
