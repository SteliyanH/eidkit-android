/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import android.nfc.tech.IsoDep
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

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
 * ## THE SEAM, AND WHY THIS CLASS IS SHAPED THE WAY IT IS
 *
 * The iOS twin's reader session produced a BLOCKING defect in four consecutive
 * independent reviews, each fix introducing the next, and was in the end deleted
 * rather than fixed. Those two facts were one fact: it kept producing defects
 * because it was the part no test could execute. `IsoDep` sits in exactly that
 * position and cannot be deleted, so it is made as small as it can be made.
 *
 * Everything this class does is above [NFCLink] and is exercised against
 * `FakeNFCLink` on a plain JVM: deriving [capabilities], applying the timeout,
 * refusing a command the link cannot carry, checking the link is up, encoding,
 * decoding, and converting every failure into a typed one. `IsoDepNFCLink`
 * below it forwards and nothing else.
 *
 * ## WHAT STILL NEEDS A DEVICE — the whole list, and it is six lines
 *
 * Nothing on this list is a decision; each is a question about what Android
 * does, and no fake can answer one of them:
 *
 *  1. that `IsoDep.getMaxTransceiveLength()` is the number this class then
 *     advertises upward;
 *  2. that `IsoDep.isExtendedLengthApduSupported()` describes what the link
 *     really carries;
 *  3. that writing `IsoDep.timeout` takes effect on the reader;
 *  4. that `IsoDep.transceive` puts these exact bytes on the wire and returns
 *     the card's answer unchanged;
 *  5. WHICH exception class Android raises for a tag that left the field, for a
 *     connection the host closed, and for an I/O failure — the three `catch`
 *     clauses in `IsoDepNFCLink`;
 *  6. that an `IsoDep` handle is safe to use from a thread other than the one it
 *     arrived on, which is assertion 1 of 3 below.
 *
 * Items 1 to 4 are proved by the card rung of the proof ladder and by nothing
 * else. A green CI run is not card proof.
 *
 * ## THREAD SAFETY — THE ONE PLACE THE PLATFORM MAKES THE GUARANTEE UNPROVABLE
 *
 * This carries the assertion the compiler cannot check, and it is one of exactly
 * THREE in this library (docs/API-NAMES.md §1.1) — the other two being
 * `SecureMessagingWrapper` and `UsbCCIDBulkLink`. `IsoDep` is an ordinary Java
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
 *  1. this class adds **no UNGUARDED mutable state** — [link] and [capabilities]
 *     are `val`, and the one `var`, the exchange flag claim 3 rests on, is read
 *     and written only under its lock;
 *  2. the tag has **exactly one user from the moment it is wrapped** — the host
 *     receives it, connects, hands it over, and does not read it again;
 *  3. **at most one exchange is in flight, AND THIS CLASS IS WHAT GUARANTEES
 *     IT.** It used to say `DirectCardConnection` refuses overlap, which is true
 *     and is not this type's property: this constructor and [transceive] are
 *     both public, and a host is under no obligation to reach this class through
 *     that connection. An assertion may not rest on a collaborator the caller can
 *     decline to use. A second concurrent [transceive] is now refused here with
 *     [TransportError.SessionAlreadyInProgress] — the same refusal
 *     `DirectCardConnection` makes, with the same meaning, so a host meets one
 *     rule and not two.
 *
 * The residual risk is exactly one thing, and it is worth stating to a host: a
 * host that keeps its own reference to the `IsoDep` and uses it alongside an
 * operation. That host has a bug against the platform's own single-tag model
 * too.
 *
 * **A FOURTH ASSERTION APPEARING IN EITHER REPOSITORY IS A REVIEW QUESTION.**
 *
 * @param link the contactless link. The `IsoDep` constructor below is what a
 *   host normally calls; this one exists so the whole of the logic above it can
 *   be driven from a JVM test.
 * @param timeoutMillis the per-exchange timeout to write to the link, or `null`
 *   to leave the reader's own default alone. IT IS NULL BY DEFAULT AND NO NUMBER
 *   IS INVENTED HERE: the platform default varies by device, this library has
 *   measured none of them, and a hard-coded millisecond count in a library is
 *   the shape of guess `CardTransportCapabilities` exists to abolish. A host
 *   running a key-agreement ceremony against a slow chip should raise it.
 */
public class NFCCardTransport(private val link: NFCLink, timeoutMillis: Int? = null) : CardTransport {

    /** The constructor a host calls, with the handle it was given by the platform. */
    public constructor(isoDep: IsoDep, timeoutMillis: Int? = null) : this(IsoDepNFCLink(isoDep), timeoutMillis)

    override val capabilities: CardTransportCapabilities = capabilitiesFor(link)

    private val exchangeLock = ReentrantLock()

    /**
     * Whether an exchange is in flight. See claim 3 above: this is what makes
     * that claim a property of this class rather than of its caller's plumbing.
     */
    private var isExchanging = false

    init {
        if (timeoutMillis != null) {
            require(timeoutMillis > 0) { "a transceive timeout must be positive, not $timeoutMillis" }
            link.timeoutMillis = timeoutMillis
        }
    }

    /**
     * One exchange, off the caller's thread.
     *
     * `IsoDep.transceive` BLOCKS, and a `suspend` function that blocks the
     * dispatcher it was called on is a defect that only appears under load. The
     * hop is here rather than in the seam so that the seam stays synchronous and
     * a fake can be a plain function.
     *
     * @throws TransportError.NotConnected if the host's link is already down.
     * @throws TransportError.CommandTooLong if the encoded command exceeds what
     *   the link advertised.
     * @throws TransportError.TruncatedResponse if the card answered too few
     *   bytes to carry a status word.
     * @throws TransportError.ConnectionLost if the card left the field.
     * @throws TransportError.CommunicationFailed for any other link failure.
     * @throws TransportError.SessionAlreadyInProgress when another exchange is
     *   already in flight on this transport. A card is a single-session device;
     *   there is no correct second answer to give a concurrent caller.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        // CLAIMED BEFORE THE DISPATCHER HOP, RELEASED AFTER IT. The lock is
        // never held across the suspension — only the flag survives it — so
        // there is nothing here for a coroutine dispatcher to deadlock on.
        exchangeLock.withLock {
            if (isExchanging) throw TransportError.SessionAlreadyInProgress
            isExchanging = true
        }
        try {
            return withContext(Dispatchers.IO) { exchange(command) }
        } finally {
            exchangeLock.withLock { isExchanging = false }
        }
    }

    private fun exchange(command: CommandAPDU): ResponseAPDU {
        // A CHECK THAT CAN RACE, AND IS STILL WORTH MAKING. The card can leave
        // between this line and the next, and then the link raises instead — the
        // conversion below catches that. What this buys is the common case: a
        // host that never connected, or that closed the link and kept the
        // transport, gets NotConnected instead of a platform exception whose
        // class it would have to know.
        if (!link.isConnected) {
            throw TransportError.NotConnected
        }

        // `serialize` raises CommandTooLong for a body no ISO 7816-4 length
        // field can express. That is a fact about the ENCODING and is left to
        // travel unchanged; the check below is about this LINK.
        val encoded = command.serialize()
        if (encoded.size > capabilities.maxCommandLength) {
            throw TransportError.CommandTooLong(encoded.size, capabilities.maxCommandLength)
        }

        val answer = try {
            link.transceive(encoded)
        } catch (typed: TransportError) {
            // A TRANSPORT ERROR REACHES THE CALLER UNCHANGED. docs/API-NAMES.md
            // §3.1: widening it into CardError.Transport is legal and changes the
            // value a caller catches, which is a migration rather than a
            // refactor. The iOS twin has a test for this and so does this module.
            throw typed
        } catch (cancelled: CancellationException) {
            // Cancellation is not a link failure and must not be converted into
            // one: swallowing it here would leave a cancelled coroutine running
            // to completion, which is the bug that looks like a leak.
            throw cancelled
        } catch (failure: Exception) {
            // THE NET. A seam implementation that lets a platform exception
            // escape still produces a typed error rather than an exception a
            // caller three layers up has to know the class of.
            AndroidLog.transport.error("the contactless link raised ${failure.javaClass.name}")
            throw TransportError.CommunicationFailed
        }

        // `fromRawEncoding` copies the body out of the array the link handed
        // back, so a link that keeps its buffer and overwrites it cannot reach
        // into a response a caller is already holding.
        return ResponseAPDU.fromRawEncoding(answer)
    }

    private companion object {

        /**
         * The largest command a short-form ISO 7816-4 length field can express:
         * four header bytes, one Lc, its two hundred and fifty-five body bytes,
         * and one Le.
         *
         * spec-cite ISO 7816-4 §5.1 — the short-form ceiling, generic to every
         * ISO 7816 card. An exchange size, not card knowledge.
         */
        const val SHORT_FORM_MAXIMUM_APDU = 261

        /**
         * WHAT THE LINK SAYS, REPORTED UPWARD AND NOT SECOND-GUESSED.
         *
         * `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 row 3 is what this is written
         * against: the predecessor asked which CLASS the transport was, inside
         * card logic, and the two branches trimmed their output differently.
         * These two numbers and this flag are the whole of what the layers above
         * are allowed to know about the link.
         *
         * TWO DECISIONS LIVE HERE AND BOTH ARE TESTED.
         *
         * The extended-length flag is passed through EXACTLY as the platform
         * reports it, including when it disagrees with the length. A link may
         * legitimately accept extended-length FRAMING while capping the total
         * exchange low — an extended case-2 command is seven bytes and asks for
         * a large answer — so overriding the platform's own answer would be this
         * library inventing a fact about hardware it cannot see.
         * `ExtendedLengthAdapter` already clamps against the length separately,
         * which is the right place for that judgement.
         *
         * A maximum of zero or less is not a small link; it is a link reporting
         * nothing. Passing it on would make `ExtendedLengthAdapter` refuse every
         * command with a body, turning a reporting failure into a total failure,
         * so the short-form ceiling is used instead and the substitution is
         * logged. Nothing is floored otherwise: real handsets report values
         * BELOW that ceiling and a floor would be a lie about those.
         */
        fun capabilitiesFor(link: NFCLink): CardTransportCapabilities {
            val reported = link.maxTransceiveLength
            val carried = if (reported > 0) {
                reported
            } else {
                AndroidLog.transport.error(
                    "the link reported a maximum transceive length of $reported; " +
                        "using the short-form ceiling instead",
                )
                SHORT_FORM_MAXIMUM_APDU
            }
            return CardTransportCapabilities(
                maxCommandLength = carried,
                // `IsoDep` publishes ONE number and it bounds the buffer in both
                // directions. Advertising a different response ceiling would be a
                // second guess dressed as a fact.
                maxResponseLength = carried,
                supportsExtendedLength = link.isExtendedLengthApduSupported,
                // A card can leave the field at any moment. This is what tells the
                // layers above to expect it, without any of them asking what kind
                // of reader is attached.
                isRemovable = true,
            )
        }
    }
}
