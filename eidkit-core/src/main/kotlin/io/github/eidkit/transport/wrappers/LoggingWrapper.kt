/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.transport.wrappers

import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportWrapper
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU

/**
 * Emits one debug line per exchange.
 *
 * COMMAND AND RESPONSE BODIES ARE NOT LOGGED, ever, on either platform. A body
 * on this link carries a PIN, a CAN, a PUK or a certificate, and a library that
 * writes those into a device log has handed them to every application that can
 * read one. Instruction bytes and status words only.
 *
 * THREAD SAFETY: nothing owed. It stores only [base].
 */
public class LoggingWrapper(override val base: CardTransport) : CardTransportWrapper {
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 2 — logging lands with the wrappers it observes")
}
