/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport.wrappers

import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.core.error
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportWrapper
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU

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

    /**
     * Logs the header, the two LENGTHS and the status word. Never a body.
     *
     * The counts are logged because a length is a diagnosis — "the card
     * returned nothing" and "the card returned 300 bytes" are different
     * problems — and a count discloses nothing a wire-length observer could not
     * already see. The BYTES are what carry the PIN.
     *
     * A FAILURE IS LOGGED AND RETHROWN UNCHANGED. This wrapper observes; it
     * never converts, wraps or swallows. A `TransportError` that passes through
     * here is the same value the caller catches, which is the property
     * `CardTransport.transceive` requires of every stage.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        Log.transport.debug {
            val header = listOf(command.cla, command.ins, command.p1, command.p2)
                .joinToString(" ") { "%02X".format(it) }
            "-> $header Lc ${command.data?.size ?: 0} Le ${command.le ?: -1}"
        }
        try {
            val response = base.transceive(command)
            Log.transport.debug { "<- ${response.data.size} bytes, SW ${response.statusWord.hexString}" }
            return response
        } catch (failure: Throwable) {
            // The type, not the message: a reader of this line should be able to
            // tell a link failure from a checksum failure without parsing prose.
            Log.transport.error("<- failed: ${failure::class.simpleName}: ${failure.message}")
            throw failure
        }
    }
}
