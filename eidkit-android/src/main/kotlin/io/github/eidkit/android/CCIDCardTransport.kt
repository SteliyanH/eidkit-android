/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.android

import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbInterface
import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportCapabilities
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU

/**
 * A [CardTransport] over a USB CCID reader.
 *
 * **ANDROID ONLY, AND A REAL CAPABILITY iOS DOES NOT HAVE.** CoreNFC is
 * contactless-only and there is no iOS counterpart to this file. It is on the
 * "Android only, anticipated" list in docs/API-NAMES.md §8 and needs no mirror.
 *
 * ## IT IS A CAPABILITY, NOT AN ASSUMPTION
 *
 * war-council.yaml requires that USB support be modelled as something the
 * transport ADVERTISES — through [CardTransportCapabilities] — and never as
 * something a layer above assumes. `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row
 * 3 is what that rule is written against: the predecessor's `readCertificate()`
 * did `is CCIDEIDDevice -> chunked` / `is NFCEIDDevice -> one extended read`,
 * inside card logic, and the two branches produced differently trimmed output.
 * **No code above the transport layer may ask which kind of reader is attached.**
 *
 * ## THE HOST OWNS THE USB HANDLE
 *
 * Same rule as NFC. The application runs the `UsbManager` permission flow,
 * claims the interface, and hands over a connection that is already open. This
 * library declares no USB permission and no `android.hardware.usb.host` feature;
 * a library that declared them would silently widen the manifest of every
 * application depending on it.
 *
 * ## THE RISKIEST FILE OF THE WHOLE PORT, AND IT IS DELIBERATELY EMPTY
 *
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §9 risk 3 names it: the predecessor's
 * `CCIDEIDDevice.kt` is 27 KB of USB protocol — the largest single file in the
 * module — with no tests. It is not ported in this pass and it will not be
 * ported by transcription. It lands behind the same discipline everything else
 * does: a byte-parity harness against the existing implementation, plus the
 * vsmartcard USB CCID emulator, which is the only way to get it under test
 * without a drawer of readers.
 *
 * ## THREAD SAFETY
 *
 * When this is implemented it owes the same two things `NFCCardTransport` owes,
 * and it must not add a third unchecked assertion without a review.
 */
public class CCIDCardTransport(private val connection: UsbDeviceConnection, private val usbInterface: UsbInterface) :
    CardTransport {

    override val capabilities: CardTransportCapabilities
        get() = TODO("Wave 5 — CCID lands behind a byte-parity harness and a USB emulator")

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 5 — CCID lands behind a byte-parity harness and a USB emulator")
}
