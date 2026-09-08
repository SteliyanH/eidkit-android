/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

/**
 * THE SEAM UNDER `CCIDCardTransport`: two bulk transfers, and nothing else.
 *
 * ## What a USB CCID reader genuinely needs a device for
 *
 * The predecessor's answer was twenty-seven kilobytes. Almost all of it was
 * protocol: ten-byte headers, little-endian lengths, sequence numbers, slot and
 * command status bits, chained blocks, retry loops. None of that needs hardware.
 * It is arithmetic over a byte string, it is where the defects were, and it now
 * lives above this interface in `CCIDFrame` and `CCIDCardTransport`, where a
 * fake drives every branch of it on a plain JVM.
 *
 * What is left is this: **put these bytes on the bulk-OUT endpoint, and take
 * whatever is on the bulk-IN endpoint.** Two methods, four arguments each, and
 * `UsbCCIDBulkLink` implements both by forwarding to
 * `UsbDeviceConnection.bulkTransfer`. Enumerating the device, asking for
 * permission and claiming the interface are the HOST's, exactly as connecting an
 * `IsoDep` is (docs/API-NAMES.md §2.1); this library declares no USB permission
 * and no `android.hardware.usb.host` feature, because a library that declared
 * them would silently widen the manifest of every application depending on it.
 *
 * ## The failure contract is a number, and that is Android's doing
 *
 * `UsbDeviceConnection.bulkTransfer` reports a timeout, a stall, an unplugged
 * device and a closed connection as one negative value, and no supported call
 * distinguishes them. An implementation of this interface reports the same way
 * rather than inventing a distinction the platform does not make — see
 * `CCIDCardTransport` for what it does with one.
 *
 * A return of ZERO is not a failure: it is a transfer that moved nothing, which
 * a bulk endpoint is allowed to do. The transport bounds how many of those it
 * will accept before giving up, because a link that makes no progress for ever
 * is indistinguishable from one that has stopped.
 *
 * ## Thread safety (docs/API-NAMES.md §1.1)
 *
 * As for `NFCLink`: constructed on one thread, used on another, one transfer in
 * flight at a time because `DirectCardConnection` refuses overlap. The
 * implementation that holds a real `UsbDeviceConnection` — `UsbCCIDBulkLink` —
 * carries assertion 3 of 3, argued on that class.
 *
 * **THAT SENTENCE IS THE ONE THE OTHER TWO ASSERTIONS STOPPED RELYING ON, AND
 * IT IS STILL WHAT THIS PATH RESTS ON.** `NFCCardTransport` and
 * `SecureMessagingWrapper` each refuse a second concurrent exchange themselves;
 * nothing on the CCID path does. The exchange-level refusal belongs on
 * `CCIDCardTransport.transceive`, not on the two methods below — one APDU
 * exchange is many transfers, so a flag here would refuse simultaneous
 * transfers while still permitting interleaved exchanges. The open item is
 * argued in full in `UsbCCIDBulkLink`'s KDoc and recorded in
 * docs/API-NAMES.md §1.1a.
 */
public interface CCIDBulkLink {

    /**
     * Writes [length] bytes of [frame] from [offset] to the bulk-OUT endpoint.
     *
     * The array MUST NOT be retained or written to.
     *
     * @return the number of bytes transferred, or a negative value if the
     *   transfer failed. Never throws.
     */
    public fun write(frame: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int

    /**
     * Reads at most [length] bytes from the bulk-IN endpoint into [into] at
     * [offset].
     *
     * @return the number of bytes transferred, which may be fewer than [length]
     *   and may be zero, or a negative value if the transfer failed. Never
     *   throws.
     */
    public fun read(into: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int
}
