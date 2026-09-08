/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import io.github.steliyanh.eidkit.core.TransportError

/**
 * THE SEAM UNDER `NFCCardTransport`, AND EVERYTHING BELOW IT NEEDS A DEVICE.
 *
 * ## Why this interface exists at all
 *
 * The iOS twin's reader session produced a BLOCKING defect in four consecutive
 * independent reviews, each fix introducing the next, and was ultimately deleted
 * and handed to the host. Those two facts were one fact: it kept producing
 * defects precisely because it was the part no test could execute. `IsoDep` is
 * in exactly that position on this platform, and it cannot be deleted — NFC is
 * the point. So it is made SMALL instead.
 *
 * This interface is the whole of what EIDKit asks of a contactless link. There
 * are five members and not one of them decides anything: four report a number or
 * a flag the platform already computed, and the fifth hands bytes over and gives
 * bytes back. `IsoDepNFCLink` is the only implementation that touches Android,
 * and it is pure forwarding — a reviewer can read it in under a minute and there
 * is nothing in it for a test to have caught.
 *
 * **EVERY DECISION IS ABOVE THIS LINE.** Capability derivation, the length
 * guard, the connectedness check, the encode and the decode, the copies, and the
 * mapping of every failure onto [TransportError] all live in
 * `NFCCardTransport`, are exercised against `FakeNFCLink`, and run on a plain
 * JVM with no device, no emulator and no card. If logic ever appears BELOW this
 * interface, the seam has been put in the wrong place.
 *
 * ## It is public on purpose
 *
 * A host with a reader this library has never heard of — a Bluetooth reader, a
 * bench harness, a replay of a captured session — implements this and gets the
 * whole stack above it. That is the same subtraction §2.1 makes everywhere else:
 * the library owns no reader session, so the handle is somebody else's to
 * supply.
 *
 * ## Thread safety (docs/API-NAMES.md §1.1)
 *
 * An implementation inherits `CardTransport`'s obligation through the transport
 * that holds it: it is constructed on one thread and used on another, and at
 * most one [transceive] is in flight because `DirectCardConnection` refuses
 * overlap. `IsoDepNFCLink` discharges it by owning one `val` and nothing else.
 */
public interface NFCLink {

    /**
     * The largest byte string the link will carry, as the platform reports it.
     *
     * `IsoDep.getMaxTransceiveLength()`. Reported UP rather than assumed, which
     * is what `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 3 is about: the
     * predecessor branched on the concrete transport class inside card logic
     * instead, and the two branches trimmed their output differently.
     */
    public val maxTransceiveLength: Int

    /**
     * Whether the link carries ISO 7816-4 extended length fields.
     *
     * `IsoDep.isExtendedLengthApduSupported()`. This is the platform's answer and
     * `NFCCardTransport` reports it verbatim — see the note there on why it does
     * not second-guess it against [maxTransceiveLength].
     */
    public val isExtendedLengthApduSupported: Boolean

    /** Whether the host's connection is still up. `IsoDep.isConnected()`. */
    public val isConnected: Boolean

    /**
     * The per-exchange timeout in milliseconds. `IsoDep.getTimeout()`.
     *
     * A `var`, because the platform's is: it is the one piece of link state a
     * caller is allowed to change, and a link whose default is too short turns a
     * slow chip into a communication failure. `NFCCardTransport` writes it at
     * most once, during construction, and only when it was given a value.
     */
    public var timeoutMillis: Int

    /**
     * One exchange: command bytes in, response bytes out. `IsoDep.transceive()`.
     *
     * The array handed in MUST NOT be retained or written to; the array handed
     * back becomes the caller's. `NFCCardTransport` copies on both sides anyway,
     * because `ByteArray` is mutable where Swift's `[UInt8]` is a value type and
     * an implementation that forgets is not something Kotlin will report.
     *
     * @throws TransportError for a link failure. An implementation that lets a
     *   platform exception escape is not a defect a caller has to survive:
     *   `NFCCardTransport` converts anything else to
     *   [TransportError.CommunicationFailed] rather than let it out.
     */
    public fun transceive(command: ByteArray): ByteArray
}
