/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.transport.wrappers

import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportWrapper
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU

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
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 2 — length negotiation is ported behind a byte-parity harness")
}
