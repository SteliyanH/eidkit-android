/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.core

/**
 * Failures of the link to the card.
 *
 * Mirrors `TransportError` in the iOS twin, case for case. Swift models it as an
 * enum; Kotlin models it as a sealed class whose subtypes carry the same names
 * in `UpperCamelCase`, per docs/API-NAMES.md rule 3.
 *
 * MOST OF THESE ARE RAISED BY THE HOST, NOT BY THE LIBRARY, and they stay in the
 * taxonomy for that reason (docs/API-NAMES.md §2.1). The host owns the reader
 * session — `NfcAdapter.ReaderCallback` and the USB permission flow on this
 * platform — and a host that invents its own error vocabulary for reader
 * failures defeats the point of a typed error domain.
 *
 * The exception is [SessionAlreadyInProgress], which `DirectCardConnection`
 * raises itself.
 *
 * These are thrown BARE, never wrapped in `CardError.Transport`. See
 * docs/API-NAMES.md §3.1: the widening is legal but it changes the value a
 * caller catches, and that is an API change with a migration rather than a
 * refactor.
 */
public sealed class TransportError(message: String) : Exception(message) {

    /** The host has not connected the link. */
    public data object NotConnected : TransportError("not connected to a card")

    /** The card left the field, the reader was unplugged, or connect failed. */
    public data object ConnectionLost : TransportError("the connection to the card was lost")

    public data object CommunicationFailed : TransportError("the exchange with the card failed")

    /**
     * Not exactly one card.
     *
     * ZERO AND TWO ARE THE SAME CASE, and this platform must not invent a third
     * (docs/API-NAMES.md §2.1). A host that cannot proceed with a single card
     * reports this, whichever way the count went wrong.
     */
    public data object MoreThanOneCardFound : TransportError("expected exactly one card")

    /** The card does not speak ISO 7816-4. */
    public data object UnsupportedCard : TransportError("the card does not speak ISO 7816-4")

    public class CommandTooLong(public val length: Int, public val maximum: Int) :
        TransportError("command of $length bytes exceeds the link maximum of $maximum")

    public class TruncatedResponse(public val byteCount: Int) :
        TransportError("response of $byteCount bytes is too short to carry a status word")

    public class MalformedCommand(public val reason: String) : TransportError("malformed command: $reason")

    /** The user dismissed the reader UI. */
    public data object Cancelled : TransportError("cancelled")

    /** The device cannot read, or the platform refused to create a session. */
    public data object ReadingUnavailable : TransportError("card reading is unavailable")

    /** The 61xx chain bound in `GetResponseWrapper` was exceeded. */
    public class GetResponseChainTooLong(public val exchanges: Int) :
        TransportError("the card asked for more data $exchanges times without finishing")

    /**
     * A second operation was started on a connection that already had one.
     *
     * LIBRARY BEHAVIOUR, NOT HOST ADVICE. `DirectCardConnection` raises this. A
     * card is a single-session device and so is `IsoDep`: PACE, the
     * secure-messaging send-sequence counter and the PIN retry counter are all
     * card-side state that two interleaved operations corrupt, and the
     * corruption presents as a card fault rather than as a programming error.
     */
    public data object SessionAlreadyInProgress : TransportError("a card operation is already in progress")
}
