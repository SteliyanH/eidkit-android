/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.core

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

    /**
     * The exchange failed and the link could not say more than that.
     *
     * **THIS IS THE CASE FOR A FAILURE THAT IS NOT A STATEMENT ABOUT ANYBODY'S
     * PROTOCOL**: a bulk endpoint that stops making progress, a refusal the
     * reader reported correctly and did not explain, an exception raised below
     * a seam. Where the reader's OWN stated protocol is contradicted, the case
     * is [ProtocolViolation] and it names what the reader did.
     */
    public data object CommunicationFailed : TransportError("the exchange with the card failed")

    /**
     * The link itself misbehaved, and [reason] says how.
     *
     * ## ANDROID ONLY. **THE iOS TWIN MUST NOT MIRROR THIS CASE.**
     *
     * This is a deliberate, recorded platform-specific case and not drift. It
     * exists because USB CCID is a capability only this platform has
     * (docs/API-NAMES.md §8, and war-council.yaml: "CCID is Android-only and is
     * modelled as a capability the transport ADVERTISES"), and CCID is a framing
     * protocol THIS LIBRARY SPEAKS. `CCIDCardTransport` reads message types,
     * sequence numbers, slot numbers, declared lengths and chain parameters off
     * the wire and can therefore catch the reader contradicting the
     * specification.
     *
     * **The twin has no such site and one must not be manufactured for it.**
     * CoreNFC's `NFCISO7816Tag.sendCommand` returns a decoded
     * `(Data, UInt8, UInt8)`: the ISO 14443-4 block framing, the block-number
     * sequencing, the chaining and the waiting-time extension all happen below
     * a closed API, so no iOS code inspects a frame and there is nothing there
     * for a reader to violate in this library's sight. When that framing IS
     * violated on iOS, CoreNFC reports an opaque `NFCReaderError` code — which
     * is `CommunicationFailed`, precisely because no reason can be filled in.
     * A case a host can switch over but never receive is a promise the library
     * does not keep; this project deleted five `CardSessionStatus` cases for
     * exactly that reason (docs/API-NAMES.md §2.2) and will not add one back.
     *
     * ## What [reason] is for, and what it must not contain
     *
     * A HOST MUST BE ABLE TO TELL "THIS READER IS BROKEN" FROM "THE CABLE FELL
     * OUT", and before this case it could not: five distinct CCID violations all
     * arrived as one reasonless [CommunicationFailed]. The reason names what the
     * reader DID — which field disagreed, and what it disagreed with. It is
     * diagnostic text for a log and a bug report; it is NOT control flow, and
     * nothing in this library or above it may branch on its content. That rule
     * is the whole of why both predecessors' `errMsg == "..."` comparisons are
     * forbidden (war-council.yaml, "Typed errors only").
     *
     * It carries CCID protocol facts, never card facts: no file identifier, no
     * dedicated-file path, no key reference and no status word. Every value it
     * interpolates was supplied by the reader at run time.
     */
    public class ProtocolViolation(public val reason: String) :
        TransportError("the reader violated the CCID protocol: $reason")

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
