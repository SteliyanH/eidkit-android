/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.android

import android.nfc.tech.IsoDep
import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportCapabilities
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU

/**
 * A [CardTransport] over an `IsoDep` the HOST already connected.
 *
 * ## THE HOST OWNS THE READER SESSION (docs/API-NAMES.md §2.1)
 *
 * This class does not call `IsoDep.connect()`, does not own an `NfcAdapter`,
 * does not register a `ReaderCallback` and does not close anything. The
 * application does all of that, in an `Activity` it owns, exactly as the
 * predecessor Android application always did. The library is handed a live
 * handle and hands back an APDU exchange.
 *
 * ```kotlin
 * // in the host's NfcAdapter.ReaderCallback
 * val isoDep = IsoDep.get(tag) ?: return report(TransportError.UnsupportedCard)
 * isoDep.connect()
 * val reader = EIDReader(profile, DirectCardConnection(NFCCardTransport(isoDep)))
 * ```
 *
 * The host's responsibilities are the same five as on iOS, and it should state
 * them in the same words: exactly one card; connect, and report the failure if
 * it does not come up; end the reader mode on error; cancel the awaiting
 * coroutine when the user backs out; **and funnel every outcome through one
 * first-wins report**, because a host that reports from two places reports
 * twice.
 *
 * ## THREAD SAFETY — THE ONE PLACE THE PLATFORM MAKES THE GUARANTEE UNPROVABLE
 *
 * This carries the assertion the compiler cannot check, and it is one of exactly
 * two in this library (docs/API-NAMES.md §1.1). `IsoDep` is an ordinary Java
 * object with no thread-safety documentation of any kind — the identical
 * position CoreNFC leaves the iOS twin in, where `NFCISO7816Tag` is an `@objc`
 * protocol that predates the annotation and has never been audited. There is no
 * supported way to obtain a handle with a stated guarantee, and no wrapper can
 * manufacture one the platform does not make.
 *
 * The limit does not go away; the only question is who writes the assertion.
 * Writing it once here, beside the argument, is strictly better than every host
 * writing it in application code. The argument, in three independently
 * checkable claims:
 *
 *  1. this class adds **no mutable state of its own** — both properties are
 *     `val`, and [capabilities] is an immutable value;
 *  2. the tag has **exactly one user from the moment it is wrapped** — the host
 *     receives it, connects, hands it over, and does not read it again;
 *  3. **at most one exchange is in flight**, because `DirectCardConnection`
 *     refuses overlap.
 *
 * The residual risk is exactly one thing, and it is worth stating to a host: a
 * host that keeps its own reference to the `IsoDep` and uses it alongside an
 * operation. That host has a bug against the platform's own single-tag model
 * too.
 *
 * **A THIRD ASSERTION APPEARING IN EITHER REPOSITORY IS A REVIEW QUESTION.**
 */
public class NFCCardTransport(private val isoDep: IsoDep) : CardTransport {

    override val capabilities: CardTransportCapabilities =
        CardTransportCapabilities(
            maxCommandLength = isoDep.maxTransceiveLength,
            maxResponseLength = isoDep.maxTransceiveLength,
            supportsExtendedLength = isoDep.isExtendedLengthApduSupported,
            // A card can leave the field at any moment. This is what tells the
            // layers above to expect it, without any of them asking what kind of
            // reader is attached.
            isRemovable = true,
        )

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 2 — the IsoDep exchange lands with the APDU codec")
}
