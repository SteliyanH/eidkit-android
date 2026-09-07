/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.android

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import io.github.eidkit.core.TransportError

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
 * ## Thread safety, and the question a reviewer should ask
 *
 * docs/API-NAMES.md §1.1 says exactly two types in this library carry an
 * assertion no compiler can check, and that **a third is a review question, not
 * a detail**. So: `UsbDeviceConnection` has no thread-safety documentation, the
 * same position `IsoDep` leaves `NFCCardTransport` in.
 *
 * The seam is what keeps the count at two, and the argument is worth checking
 * rather than taking. `CCIDCardTransport` holds no platform handle at all — it
 * holds a [CCIDBulkLink], which in a test is a plain object — so it makes no
 * claim about Android and carries no assertion. THIS class holds the handle, and
 * it holds three `val`s and nothing else. The residual claim is the same claim
 * `NFCCardTransport` already argues, about a different platform type, and it is
 * confined to the twenty lines below rather than spread through a protocol
 * implementation. **It is raised here rather than answered, and it belongs in
 * the review that reads this file.**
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
