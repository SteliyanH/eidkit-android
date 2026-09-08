/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport

import io.github.steliyanh.eidkit.transport.wrappers.ExtendedLengthAdapter
import io.github.steliyanh.eidkit.transport.wrappers.GetResponseWrapper
import io.github.steliyanh.eidkit.transport.wrappers.LoggingWrapper
import io.github.steliyanh.eidkit.transport.wrappers.RecordingWrapper
import io.github.steliyanh.eidkit.transport.wrappers.SecureMessagingWrapper
import io.github.steliyanh.eidkit.transport.wrappers.WrongLengthRetryWrapper

/**
 * Assembles the decorator stack over a raw transport.
 *
 * Built once, at session start. The secure messaging wrapper is present from the
 * beginning and inert until PACE installs keys into it.
 *
 * THREAD SAFETY: safe to publish. All three properties are `val`s of types that
 * are themselves publishable.
 *
 * @param raw the physical transport: `NFCCardTransport`, `CCIDCardTransport`, or
 *   a test double.
 * @param recording capture a transcript of logical exchanges. A transcript
 *   captured from a real card must never be committed to this repository.
 * @param logging emit one debug line per exchange. Bodies are never logged.
 */
public class CardTransportChain(raw: CardTransport, recording: Boolean = false, logging: Boolean = true) {
    /** The secure messaging stage, retained so PACE can install keys into it. */
    public val secureMessaging: SecureMessagingWrapper

    /** The recording stage, present only when recording was requested. */
    public val recorder: RecordingWrapper?

    /** The outermost transport — what the card session talks to. */
    public val transport: CardTransport

    init {
        val extended = ExtendedLengthAdapter(raw)
        val getResponse = GetResponseWrapper(extended)
        val wrongLength = WrongLengthRetryWrapper(getResponse)
        val sm = SecureMessagingWrapper(wrongLength)
        secureMessaging = sm

        var top: CardTransport = sm
        if (logging) {
            top = LoggingWrapper(top)
        }
        recorder = if (recording) RecordingWrapper(top).also { top = it } else null
        transport = top
    }
}
