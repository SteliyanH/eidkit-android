/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import android.nfc.TagLostException
import android.nfc.tech.IsoDep
import io.github.steliyanh.eidkit.core.TransportError
import java.io.IOException

/**
 * `IsoDep` behind [NFCLink]. **THIS FILE IS THE UNTESTABLE PART, AND IT IS THE
 * WHOLE OF IT.**
 *
 * Every line here forwards. Four properties read a value the platform already
 * computed, one property writes one back, and one method hands a byte string to
 * `IsoDep.transceive` and returns what came back. There is no branch that
 * chooses anything, no arithmetic, no length, no format and no state. That is
 * deliberate and it is the point of the file: what a device is needed to
 * exercise should be small enough that a reviewer reading it can see there is
 * nothing in it to get wrong.
 *
 * ## The one thing here that is not pure forwarding, named rather than hidden
 *
 * [transceive] has three `catch` clauses. They are a translation table from the
 * platform's exception classes onto [TransportError], and they are here rather
 * than above the seam ON PURPOSE. A test could assert that the table maps
 * `TagLostException` to [TransportError.ConnectionLost] — and would prove
 * nothing, because what cannot be checked without a device is not the mapping
 * but WHICH exception Android actually throws when a card leaves the field.
 * Moving the table upward would have bought a green test for the half of the
 * question that was never in doubt and left the other half exactly where it is.
 * It is named in `NFCCardTransport`'s device list instead.
 *
 * `NFCCardTransport` converts anything that escapes this class and is not a
 * [TransportError] into [TransportError.CommunicationFailed], so a platform
 * exception this file did not anticipate still reaches a caller as a typed
 * error. **That** net is tested.
 *
 * ## The platform exception is logged, not carried
 *
 * `TransportError.ConnectionLost` and its siblings are `data object`s — one
 * instance for the whole process — so calling `initCause` on one would write to
 * a value every thread in the application shares, which is precisely the §1.1
 * violation this repository exists to avoid. The platform exception is written
 * to the log instead, where a host's crash reporter can pick it up, and the
 * typed error travels alone.
 *
 * ## Thread safety (docs/API-NAMES.md §1.1)
 *
 * One `val`, no mutable state of its own. The residual claim — that an `IsoDep`
 * carrying no thread-safety documentation is safe to hand across a thread — is
 * assertion 1 of 3 and is argued on `NFCCardTransport`, where a reviewer looking
 * for the library's unchecked assertions will find it.
 */
public class IsoDepNFCLink(private val isoDep: IsoDep) : NFCLink {

    override val maxTransceiveLength: Int get() = isoDep.maxTransceiveLength

    override val isExtendedLengthApduSupported: Boolean get() = isoDep.isExtendedLengthApduSupported

    override val isConnected: Boolean get() = isoDep.isConnected

    override var timeoutMillis: Int
        get() = isoDep.timeout
        set(value) {
            isoDep.timeout = value
        }

    override fun transceive(command: ByteArray): ByteArray {
        val answer: ByteArray? = try {
            isoDep.transceive(command)
        } catch (lost: TagLostException) {
            throw report(lost, TransportError.ConnectionLost)
        } catch (notConnected: IllegalStateException) {
            throw report(notConnected, TransportError.NotConnected)
        } catch (failed: IOException) {
            throw report(failed, TransportError.CommunicationFailed)
        }
        // `IsoDep.transceive` is declared to return a byte array and is not
        // documented to return null, but it is a platform type and Kotlin cannot
        // hold it to that. A null here is a link that answered nothing.
        if (answer == null) {
            AndroidLog.transport.error("IsoDep.transceive returned nothing")
            throw TransportError.ConnectionLost
        }
        return answer
    }

    private fun report(cause: Throwable, error: TransportError): TransportError {
        AndroidLog.transport.error("IsoDep.transceive raised ${cause.javaClass.name}: reporting $error")
        return error
    }
}
