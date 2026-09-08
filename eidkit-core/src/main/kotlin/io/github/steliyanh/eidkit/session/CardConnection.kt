/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.session

import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CardTransport
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Progress a connection can surface while an operation runs.
 *
 * Deliberately a closed set of states rather than strings: the library does not
 * own the user's language, and a host that wants to localise needs something it
 * can exhaust over.
 *
 * ## EXACTLY WHAT THE LIBRARY EMITS, AND NOTHING ELSE — MIRROR THE SUBTRACTION
 *
 * It carried five further cases on iOS — `waitingForCard`, `connected`,
 * `writingCard`, `success` and `failed(CardError)` — which the deleted
 * reader-session owner used to send. Nothing in either library can produce them
 * now: the host owns the reader UI, so it already knows when it is waiting for a
 * card and when one connected, and the outcome of an operation is the value
 * `EIDReader` returns or the exception it throws, not a status. **A case a host
 * can exhaust over but never receive is a promise the library does not keep.**
 * This platform drops the same five, or the two types stop being translations of
 * each other.
 *
 * `writingCard` was the one worth naming, because it was not obviously dead:
 * `changePin` and `unblockCard` do write. IT WAS RESOLVED BY NAMING THE
 * OPERATION RATHER THAN CATEGORISING IT, which is why this type has
 * [Running] and no read/write pair at all. Do not re-derive the reasoning:
 * THE LIBRARY CANNOT KNOW WHETHER AN OPERATION WRITES. Operations are named by
 * the PROFILE, which the host supplies and may define freely, so a read/write
 * split would have to be declared in configuration and then trusted by the
 * library for the sake of a progress message.
 *
 * Adding a case back is a two-platform change, landing in both repositories in
 * the same review.
 */
public sealed class CardSessionStatus {
    /** PACE is running. The card is present and the secure channel is not up yet. */
    public data object EstablishingSecureChannel : CardSessionStatus()

    /**
     * The secure channel is up and the named profile operation is running.
     *
     * [operation] is the profile's own operation name — what the host asked for.
     * It stays true for operations this library has never heard of.
     */
    public data class Running(public val operation: String) : CardSessionStatus()
}

/**
 * Obtains a transport, keeps it alive for the duration of a body, and tears it
 * down afterwards.
 *
 * Separated from `CardTransport` because the two have different lifetimes.
 *
 * ## THE LIBRARY DOES NOT OWN A READER SESSION (docs/API-NAMES.md §2.1)
 *
 * **The host owns it.** On this platform that is `IsoDep` or the USB CCID
 * handle, obtained through `NfcAdapter.ReaderCallback` or the USB permission
 * flow, in an `Activity` the application owns. That is what the predecessor
 * Android application always did, and `EIDREADER_LIBRARY_ARCHITECTURE.md` calls
 * that abstraction — `IEIDDevice.transceiveData`, one method — genuinely good.
 * Session ownership was added by the iOS extraction and has been given back.
 *
 * The seam iOS built to make the reader session testable — `CardReaderSession`,
 * `CardReaderSessionDelegate`, `CardReaderSessionFactory`, `DetectedCard`,
 * `ReaderSessionInvalidation`, `ConnectLifecycle`, `NFCCardConnection`,
 * `OneShotContinuation` — is DELETED, and **this platform must not implement it
 * in order to match iOS. Matching iOS now means not building it.** The seam
 * worked as designed and the component behind it still failed four consecutive
 * independent reviews, each with a blocking defect created by the previous
 * round's fix.
 *
 * ## THREAD SAFETY (docs/API-NAMES.md §1.1)
 *
 * Safe to publish. An implementation owes no unguarded mutable state, a
 * [withTransport] callable from any thread, and — the part that is a REFUSAL
 * rather than a guarantee — rejection of a second concurrent call with
 * [TransportError.SessionAlreadyInProgress]. That refusal is what allows
 * `CardTransport.transceive` to decline to be reentrant.
 */
public interface CardConnection {

    /**
     * Runs [body] with a live transport.
     *
     * PLAIN, UNTYPED FAILURE, and not a candidate for typing: [body] belongs to
     * the CALLER, and its failures are in the caller's error domain, not this
     * library's. A host that throws its own type out of the body must get it
     * back unchanged.
     *
     * ONE AT A TIME. An implementation holds one card session, and a second
     * concurrent call must be refused with
     * [TransportError.SessionAlreadyInProgress] rather than allowed to
     * interleave with the first. `IsoDep` is equally single-session.
     *
     * @throws io.github.steliyanh.eidkit.core.TransportError.SessionAlreadyInProgress on overlap.
     */
    public suspend fun <T> withTransport(body: suspend (CardTransport) -> T): T

    /**
     * Reports progress, where the host has somewhere to show it.
     *
     * May arrive on whichever thread runs the operation, so a host
     * implementation that touches UI must hop. [DirectCardConnection] only
     * records what it is given.
     */
    public fun report(status: CardSessionStatus)
}

/**
 * A connection over a transport that is already open.
 *
 * **THIS IS THE HOST PATH ON BOTH PLATFORMS.** A host that owns the reader
 * session builds a transport over the handle it already holds and passes it
 * here:
 *
 * ```kotlin
 * val transport = NFCCardTransport(isoDep)
 * val reader = EIDReader(profile, DirectCardConnection(transport))
 * ```
 *
 * Only the transport's construction differs from iOS. `DirectCardConnection` and
 * `EIDReader` are identical.
 *
 * ONE OPERATION AT A TIME, and the entire mechanism is a lock and a boolean.
 * There is no session lifecycle here to model, and the deleted iOS seam is the
 * standing evidence of what modelling one costs.
 */
public class DirectCardConnection(private val transport: CardTransport) : CardConnection {

    private val lock = ReentrantLock()
    private var isBusy = false
    private val recordedStatuses = mutableListOf<CardSessionStatus>()

    /**
     * The statuses this connection has been given, oldest first.
     *
     * A SNAPSHOT. [report] arrives from whichever coroutine runs the operation
     * while a host may read this from another, so the list is copied out under
     * the lock rather than handed out to be mutated underneath its reader.
     */
    public val statuses: List<CardSessionStatus>
        get() = lock.withLock { recordedStatuses.toList() }

    override suspend fun <T> withTransport(body: suspend (CardTransport) -> T): T {
        claim()
        // Released whether the body returns or throws, so a failed operation
        // never leaves the connection unusable.
        try {
            return body(transport)
        } finally {
            release()
        }
    }

    override fun report(status: CardSessionStatus) {
        lock.withLock { recordedStatuses.add(status) }
    }

    private fun claim() {
        lock.withLock {
            if (isBusy) throw TransportError.SessionAlreadyInProgress
            isBusy = true
        }
    }

    private fun release() {
        lock.withLock { isBusy = false }
    }
}
