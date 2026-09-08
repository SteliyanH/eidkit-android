/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport.wrappers

import io.github.steliyanh.eidkit.core.Log
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.core.debug
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportWrapper
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU

/**
 * Honours the link's real length limits, and refuses a command the link cannot
 * carry rather than letting the card fail obscurely.
 *
 * On this platform the limits come from `IsoDep.getMaxTransceiveLength()` and
 * `IsoDep.isExtendedLengthApduSupported()`, reported upward through
 * `CardTransportCapabilities`.
 *
 * THREAD SAFETY: nothing owed and nothing to write. It stores only [base].
 */
public class ExtendedLengthAdapter(override val base: CardTransport) : CardTransportWrapper {

    /**
     * REFUSES WHAT THE LINK CANNOT CARRY, AND CLAMPS WHAT IT CANNOT ASK FOR.
     *
     * Two different answers to two different problems, and they are not
     * interchangeable. A command BODY too long for the link is unrecoverable —
     * truncating it would send the card a different command — so it is refused
     * with the length and the limit both named. An expected LENGTH beyond what
     * a short-only link can express is recoverable: the command is reissued
     * asking for the most the short form can carry, and the 61xx wrapper above
     * collects whatever is left.
     *
     * A PRE-ENCODED COMMAND IS NEVER REBUILT. Clamping means constructing a new
     * command out of the logical fields, and a command carrying `rawEncoding`
     * came from secure messaging with a checksum computed over exactly those
     * bytes. Its body is still length-checked; only the clamp is skipped.
     *
     * @throws io.github.steliyanh.eidkit.core.TransportError.CommandTooLong if the body
     *   exceeds the link's advertised maximum.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        val limits = base.capabilities

        val body = command.data
        if (body != null && body.size > limits.maxCommandLength) {
            throw TransportError.CommandTooLong(body.size, limits.maxCommandLength)
        }

        val expected = command.le
        if (command.rawEncoding == null &&
            expected != null &&
            expected > SHORT_FORM_MAXIMUM_LE &&
            !limits.supportsExtendedLength
        ) {
            Log.transport.debug {
                "clamping Le $expected to $SHORT_FORM_MAXIMUM_LE: the link does not carry extended length"
            }
            return base.transceive(
                CommandAPDU(
                    cla = command.cla,
                    ins = command.ins,
                    p1 = command.p1,
                    p2 = command.p2,
                    data = body,
                    le = minOf(expected, SHORT_FORM_MAXIMUM_LE),
                ),
            )
        }
        return base.transceive(command)
    }

    private companion object {
        /**
         * The most a short-form Le can ask for.
         *
         * spec-cite ISO 7816-4 §5.1 — the short Le ceiling, generic to every ISO
         * 7816 card. An exchange size, not card knowledge.
         */
        const val SHORT_FORM_MAXIMUM_LE = 256
    }
}
