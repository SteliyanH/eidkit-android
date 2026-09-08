/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import io.github.steliyanh.eidkit.core.TransportError

/**
 * `UsbDeviceConnection` behind [CCIDBulkLink]. **THIS FILE AND `IsoDepNFCLink`
 * ARE THE WHOLE OF WHAT NEEDS A DEVICE.**
 *
 * Two methods forward to `bulkTransfer` and convert a thrown platform exception
 * into the negative value the interface already documents. [of] walks the
 * interface's endpoints and picks the bulk pair. There is no protocol here, no
 * header, no length, no sequence number and no state: all of that is in
 * `CCIDFrame` and `CCIDCardTransport`, above the seam, under test.
 *
 * ## THREAD SAFETY — ASSERTION 3 OF 3, AND IT WAS RAISED BEFORE IT WAS WRITTEN
 *
 * This class carries the THIRD of the three assertions no compiler can check
 * (docs/API-NAMES.md §1.1). It was raised on this file as a review question
 * rather than added unilaterally, because §1.1 says a further assertion is a
 * review question and not a detail, and it has since been REVIEWED AND
 * APPROVED. The count moved from two to three in the same review, in both
 * repositories' manifests, so that a FOURTH is the next review question. The
 * count exists to make drift visible and is worthless the moment an assertion
 * becomes uncounted.
 *
 * **The reason is not a new licence. It is the same reason the other two rest
 * on.** `UsbDeviceConnection` has no thread-safety documentation of any kind —
 * exactly the position `IsoDep` leaves `NFCCardTransport` in on this platform,
 * and exactly the position `NFCISO7816Tag` leaves the iOS twin's
 * `NFCCardTransport` in, where it is an `@objc` protocol that predates the
 * annotation and has never been audited. That is a PLATFORM FACT, not a choice
 * this library made and not a standard it lowered. There is no supported call
 * that returns a handle with a stated guarantee, and no wrapper can manufacture
 * one the platform does not make. The limit does not go away; the only question
 * is who writes the assertion, and writing it once here, beside the argument,
 * is strictly better than every host writing it in application code.
 *
 * The argument, in three independently checkable claims — the same three
 * `NFCCardTransport` makes, about a different platform type:
 *
 *  1. this class adds **no mutable state of its own** — [connection], [bulkOut]
 *     and [bulkIn] are three `val`s and there is nothing else. The assertion
 *     covers the `UsbDeviceConnection` reference and nothing else;
 *  2. **the seam confines it.** The handle has exactly one user from the moment
 *     it is wrapped: the host runs the `UsbManager` permission flow, claims the
 *     interface, hands the connection over, and does not use it again.
 *     `CCIDCardTransport` above this class holds NO platform handle — it holds
 *     a [CCIDBulkLink], which in a test is a plain object — so it makes no
 *     claim about Android and carries no assertion of its own. The whole of the
 *     asserted surface is the twenty lines below, not a protocol
 *     implementation;
 *  3. **at most one transfer is in flight**, because `DirectCardConnection`
 *     refuses a second concurrent `withTransport`.
 *
 * **CLAIM 3 IS LOAD-BEARING AND HAS BEEN SHOWN TO BE.** It is not a convenient
 * observation: it is the claim the other two assertions also rest on, and the
 * iOS twin's ceremony suite demonstrated it by planting mutations that only a
 * single-owner channel survives — a second PACE run whose keys never replace
 * the first, a send-sequence counter that does not advance, and one instruction
 * slipping past the established channel. Each was caught. Two operations
 * interleaved on one connection break the same state in the same way here, and
 * they are refused one layer up rather than tolerated here.
 *
 * ## CLAIM 3 IS AN OPEN ITEM, AND SAYING SO IS THE POINT OF WRITING IT DOWN
 *
 * **The other two assertions stopped resting on `DirectCardConnection` and this
 * one did not.** [NFCCardTransport] and `SecureMessagingWrapper` now CLAIM the
 * exchange themselves and refuse a second concurrent one with
 * [TransportError.SessionAlreadyInProgress], because each one's constructor and
 * `transceive` are public and an assertion may not rest on a collaborator the
 * caller can decline to use. That objection applies here word for word: [of]
 * and this constructor are public, and [CCIDBulkLink] is a public interface.
 *
 * **Why the same treatment was not simply applied here.** The unit this class
 * can claim is not the unit that must not overlap. The other two are
 * `CardTransport`s whose `transceive` IS one exchange. This is a bulk-transfer
 * seam of two methods, and one APDU exchange is many transfers: chained command
 * blocks, chained response blocks, and time extensions. A busy flag on [write]
 * and [read] would refuse two SIMULTANEOUS transfers while still permitting two
 * interleaved EXCHANGES — thread A writes, thread B writes, and A reads B's
 * answer. It would READ exactly like the other two and guarantee strictly less,
 * which is this project's own signature failure and not an improvement.
 *
 * What stands in the gap today, said plainly rather than claimed as equivalent:
 * `CCIDCardTransport` draws every `bSeq` from an `AtomicInteger` and matches
 * every answer against the number it sent, so two interleaved exchanges surface
 * as a named `TransportError.ProtocolViolation` rather than as a wrong answer.
 * **That is failing DIFFERENTLY, and failing differently is not being safe.**
 *
 * **Where the fix belongs.** On `CCIDCardTransport.transceive`, which is the
 * method that is one exchange. That is a code change with its own review, and
 * it is not made here. Note also that `ThreadSafetyAssertionCountTest` pins
 * this class at three `val`s and no mutable field — the confined seam IS claim
 * 2 — so adding a lock and a flag here would fail that test and would spend
 * claim 2 to buy a weaker version of claim 3.
 *
 * The residual risk is exactly one thing, and it is worth stating to a host: a
 * host that keeps its own reference to the `UsbDeviceConnection` and uses it
 * alongside an operation. That host has a bug against the platform's own
 * single-claim model too, and nothing written on this class could have saved
 * it.
 *
 * **A FOURTH ASSERTION APPEARING IN EITHER REPOSITORY IS A REVIEW QUESTION.**
 */
public class UsbCCIDBulkLink(
    private val connection: UsbDeviceConnection,
    private val bulkOut: UsbEndpoint,
    private val bulkIn: UsbEndpoint,
) : CCIDBulkLink {

    override fun write(frame: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int =
        transfer(bulkOut, frame, offset, length, timeoutMillis)

    override fun read(into: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int =
        transfer(bulkIn, into, offset, length, timeoutMillis)

    private fun transfer(endpoint: UsbEndpoint, buffer: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int =
        try {
            connection.bulkTransfer(endpoint, buffer, offset, length, timeoutMillis)
        } catch (failure: RuntimeException) {
            // A CLOSED CONNECTION AND A REJECTED ARGUMENT BOTH ARRIVE THIS WAY, and
            // the interface already says a failure is a negative number. Converting
            // here is not a swallowed error: it is the documented contract, and the
            // transport turns it into a typed one a line later.
            AndroidLog.transport.error("UsbDeviceConnection.bulkTransfer raised ${failure.javaClass.name}")
            TRANSFER_FAILED
        }

    public companion object {
        private const val TRANSFER_FAILED = -1

        /**
         * Picks the bulk pair out of an interface the HOST has already claimed.
         *
         * This does not open the device, does not ask for permission and does not
         * claim the interface. The application does all three, in the
         * `UsbManager` flow it owns.
         *
         * @throws TransportError.ReadingUnavailable if the interface has no bulk
         *   endpoint in one of the two directions, which is to say it is not the
         *   CCID interface.
         */
        public fun of(connection: UsbDeviceConnection, usbInterface: UsbInterface): UsbCCIDBulkLink {
            var bulkOut: UsbEndpoint? = null
            var bulkIn: UsbEndpoint? = null
            for (index in 0 until usbInterface.endpointCount) {
                val endpoint = usbInterface.getEndpoint(index)
                if (endpoint.type != UsbConstants.USB_ENDPOINT_XFER_BULK) continue
                when (endpoint.direction) {
                    UsbConstants.USB_DIR_IN -> bulkIn = bulkIn ?: endpoint
                    UsbConstants.USB_DIR_OUT -> bulkOut = bulkOut ?: endpoint
                }
            }
            if (bulkOut == null || bulkIn == null) {
                AndroidLog.transport.error(
                    "the claimed interface has no bulk endpoint pair; it is not a CCID interface",
                )
                throw TransportError.ReadingUnavailable
            }
            return UsbCCIDBulkLink(connection, bulkOut, bulkIn)
        }
    }
}
