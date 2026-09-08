/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbInterface
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * A [CardTransport] over a USB CCID reader.
 *
 * **ANDROID ONLY, AND A REAL CAPABILITY iOS DOES NOT HAVE.** CoreNFC is
 * contactless-only and there is no iOS counterpart to this file. It is on the
 * Android-only list in docs/API-NAMES.md §8 and needs no mirror.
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
 * ```kotlin
 * // in the host, after the permission broadcast has been granted
 * val connection = usbManager.openDevice(device)
 * connection.claimInterface(ccidInterface, true)
 * val transport = CCIDCardTransport(connection, ccidInterface)
 * transport.powerOn()                       // the CCID analogue of IsoDep.connect()
 * val reader = EIDReader(profile, DirectCardConnection(transport))
 * ```
 *
 * ## POWER IS THE HOST'S, AND IT IS NOT TRACKED HERE
 *
 * [powerOn] and [powerOff] are the CCID analogue of `IsoDep.connect()` and
 * `close()`, so they are the host's to call and they are NOT called from
 * [transceive]. The predecessor kept an `isCardPoweredOn` flag, powered the card
 * up from inside a connect path and refused a transfer when the flag was false.
 * That flag is a copy of a fact the READER already reports on every single
 * exchange — bmICCStatus, in the status byte of every answer — and a copy that
 * can disagree with the original is worse than no copy. There is no such field
 * here. A transfer to a card that is not powered comes back with the reader
 * saying so, and is reported as [TransportError.NotConnected].
 *
 * ## THE RISKIEST FILE OF THE PORT, AND THE SEAM IS THE ANSWER TO IT
 *
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §9 risk 3 names the predecessor's
 * `CCIDEIDDevice.kt`: twenty-seven kilobytes, the largest file in its module,
 * with no tests. The response here is not to transcribe it more carefully. It is
 * to notice that almost none of it needed a device.
 *
 * Everything this class does is arithmetic over a byte string and runs against
 * `FakeCCIDBulkLink` on a plain JVM: frame assembly and parsing, sequence
 * numbering and its wrap, the read loop that survives short reads, the ceiling
 * that stops a device-supplied length becoming an allocation, both directions of
 * extended-APDU chaining, the time-extension wait, the slot and command status
 * bits, and every mapping onto [TransportError]. What is left below
 * [CCIDBulkLink] is `UsbCCIDBulkLink`: two calls to `bulkTransfer` and a walk
 * over an interface's endpoints.
 *
 * ## WHAT STILL NEEDS A DEVICE — the whole list, and it is four lines
 *
 *  1. that a real reader's bulk-OUT and bulk-IN endpoints are the ones
 *     `UsbCCIDBulkLink.of` picks out of a claimed interface;
 *  2. that `UsbDeviceConnection.bulkTransfer` moves these bytes and returns what
 *     the reader sent;
 *  3. that a real reader's timing — its time extensions and its block waiting
 *     timeout — is served by the defaults below, which are a starting point and
 *     not a measurement;
 *  4. that a real reader implements extended-APDU-level chaining the way §6.1.4
 *     describes it. It is exercised here against a fake that follows the clause;
 *     no reader has confirmed it.
 *
 * Two things are deliberately NOT on that list because they are not here at all.
 * The interrupt endpoint, which the predecessor used to watch for card insertion
 * and removal, is the host's: it is a reader-session concern and §2.1 gives the
 * host the reader session. And the predecessor's automatic power-on during
 * connect, with its two one-second sleeps, was a state machine wrapped around a
 * `runBlocking` inside a lifecycle callback; a library does not get to block a
 * host's thread for two seconds.
 *
 * ## Thread safety (docs/API-NAMES.md §1.1)
 *
 * NO ASSERTION IS CARRIED HERE, and this class is the reason the third one is as
 * small as it is. It holds no platform handle: it holds a [CCIDBulkLink], which
 * in a test is a plain object. Every property is a `val` of an immutable type
 * except the sequence source, which is an `AtomicInteger` — an already-safe
 * type, claimed and advanced in one step, so two callers cannot be given the
 * same number. The claim about `UsbDeviceConnection` belongs to
 * `UsbCCIDBulkLink`, is argued there, and is **assertion 3 of 3** — raised there
 * as a review question, and since reviewed and approved, with the count moved in
 * both repositories' manifests in the same review.
 *
 * @param link the bulk endpoint pair. The `UsbDeviceConnection` constructor
 *   below is what a host normally calls.
 * @param supportsExtendedLength whether the reader carries extended-length
 *   APDUs. FALSE BY DEFAULT AND ADVERTISED RATHER THAN ASSUMED: it is a bit in
 *   the CCID class descriptor, the host has the descriptor and this library does
 *   not, and the conservative answer is the one every reader can honour.
 * @param messageLength the reader's `dwMaxCCIDMessageLength`. The default is the
 *   smallest message that can carry a short-form APDU whole. A host that has
 *   read the descriptor should pass what it found; a larger value means fewer
 *   chained blocks and nothing else.
 * @param slot which of the reader's slots holds the card.
 * @param timeoutMillis the per-transfer timeout. Generous by default, because a
 *   reader that is waiting on a card is not a reader that has failed.
 * @param blockWaitingTimeoutMultiplier bBWI, how long the reader should wait for
 *   the card before it answers. spec-cite USB CCID 1.1 §6.1.4.
 */
public class CCIDCardTransport(
    private val link: CCIDBulkLink,
    supportsExtendedLength: Boolean = false,
    private val messageLength: Int = DEFAULT_MESSAGE_LENGTH,
    private val slot: Int = FIRST_SLOT,
    private val timeoutMillis: Int = DEFAULT_TIMEOUT_MILLIS,
    private val blockWaitingTimeoutMultiplier: Int = DEFAULT_BLOCK_WAITING_TIMEOUT_MULTIPLIER,
) : CardTransport {

    /** The constructor a host calls, with the interface it has already claimed. */
    public constructor(connection: UsbDeviceConnection, usbInterface: UsbInterface) :
        this(UsbCCIDBulkLink.of(connection, usbInterface))

    init {
        require(messageLength > CCIDFrame.HEADER_LENGTH) {
            "a CCID message must be longer than its ${CCIDFrame.HEADER_LENGTH}-byte header, not $messageLength"
        }
        require(slot in BYTE_RANGE) { "a slot number is one byte, not $slot" }
        require(timeoutMillis > 0) { "a transfer timeout must be positive, not $timeoutMillis" }
        require(blockWaitingTimeoutMultiplier in BYTE_RANGE) {
            "bBWI is one byte, not $blockWaitingTimeoutMultiplier"
        }
    }

    /**
     * ADVERTISED, NEVER ASSUMED. These four values are the whole of what the
     * layers above are allowed to know about this link, and the difference
     * between what they say here and what `NFCCardTransport` says is precisely
     * the difference §2.4 row 3 exists to keep out of card logic.
     */
    override val capabilities: CardTransportCapabilities = CardTransportCapabilities(
        maxCommandLength = if (supportsExtendedLength) EXTENDED_FORM_MAXIMUM_APDU else SHORT_FORM_MAXIMUM_APDU,
        maxResponseLength = if (supportsExtendedLength) EXTENDED_FORM_MAXIMUM_RESPONSE else SHORT_FORM_MAXIMUM_RESPONSE,
        supportsExtendedLength = supportsExtendedLength,
        // A USB reader can be unplugged and a card can be pulled out of it.
        isRemovable = true,
    )

    /**
     * bSeq, claimed and advanced as ONE step.
     *
     * The reader echoes the number it was given, and a mismatch means an answer
     * to somebody else's command — which is exactly what two callers sharing a
     * counter would produce. `DirectCardConnection` refuses overlap one layer up,
     * so this should never be contended; it is atomic anyway, because "should
     * never" is not a memory model.
     *
     * **WHAT THIS BUYS, AND WHAT IT DOES NOT.** Two interleaved exchanges on one
     * link are DETECTED here — the sequence check in [verify] turns them into a
     * named [TransportError.ProtocolViolation] rather than into a wrong answer
     * silently accepted. They are not REFUSED. `NFCCardTransport` and
     * `SecureMessagingWrapper` each claim their exchange and refuse a second
     * concurrent one, because an assertion may not rest on a collaborator the
     * caller can decline to use, and [transceive] here is public exactly as
     * theirs are. **Failing differently is not being safe**, and this is the
     * method the exchange-level claim belongs on — not `UsbCCIDBulkLink`, whose
     * two methods are transfers rather than exchanges. Recorded as an open item
     * in docs/API-NAMES.md §1.1a and in `UsbCCIDBulkLink`'s KDoc.
     *
     * IT WRAPS AT TWO HUNDRED AND FIFTY-SIX, NOT AT TWO HUNDRED AND FIFTY-FIVE.
     * The predecessor took its counter modulo two hundred and fifty-five, which
     * skips a value bSeq can hold. Harmless in practice and wrong on its face;
     * the mask below is what a one-byte field means.
     */
    private val sequenceSource = AtomicInteger(-1)

    /**
     * Claimed for the whole of ONE APDU EXCHANGE, which is the unit that must
     * not overlap.
     *
     * THE REFUSAL BELONGS HERE, NOT ON THE SEAM BELOW. `CCIDBulkLink` is
     * `write` and `read`; one exchange is MANY transfers — a chained command,
     * a chained response, and any number of time extensions. A busy flag on
     * those two methods would refuse two simultaneous TRANSFERS while still
     * admitting two interleaved EXCHANGES: A writes, B writes, A reads B's
     * answer. It would read exactly like the guarantee `NFCCardTransport` and
     * `SecureMessagingWrapper` now make, and guarantee strictly less.
     *
     * The atomic sequence number DETECTS that interleaving and reports
     * `ProtocolViolation`. Detecting is not refusing, and this class is public
     * and constructible, so it may not rest its thread-safety on a caller
     * choosing to use `CardConnection`.
     */
    private val exchangeInFlight = AtomicBoolean(false)

    /**
     * One APDU exchange, off the caller's thread.
     *
     * `bulkTransfer` BLOCKS, and a `suspend` function that blocks the dispatcher
     * it was called on is a defect that only appears under load.
     *
     * @throws TransportError.CommandTooLong if the encoded command exceeds what
     *   this link advertised.
     * @throws TransportError.NotConnected if the reader reports a card that is
     *   present but not powered.
     * @throws TransportError.ConnectionLost if the reader reports no card, if the
     *   card did not answer, or if a bulk transfer failed.
     * @throws TransportError.TruncatedResponse if the card's answer is too short
     *   to carry a status word, or a CCID message too short to carry its header.
     * @throws TransportError.ProtocolViolation when the reader contradicts the
     *   CCID protocol, WITH A REASON NAMING WHAT IT DID: a wrong message type, a
     *   wrong sequence number, a wrong slot, a declared length this link cannot
     *   carry, a reader that contradicts its own declared length, a chain or a
     *   wait that never ends, a partial command the reader did not ask the rest
     *   of, and a reserved command status. **ANDROID ONLY — the twin has no
     *   equivalent site and must not mirror the case**; see the KDoc on
     *   `TransportError.ProtocolViolation`.
     * @throws TransportError.CommunicationFailed when the failure is not a
     *   statement about anybody's protocol: a bulk endpoint that stops making
     *   progress, a refusal the reader reported correctly but did not explain as
     *   a missing card, and an exception raised below the seam.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU = withContext(Dispatchers.IO) {
        if (!exchangeInFlight.compareAndSet(false, true)) {
            throw TransportError.SessionAlreadyInProgress
        }
        try {
            typed {
                val encoded = command.serialize()
                if (encoded.size > capabilities.maxCommandLength) {
                    throw TransportError.CommandTooLong(encoded.size, capabilities.maxCommandLength)
                }
                ResponseAPDU.fromRawEncoding(exchange(encoded))
            }
        } finally {
            exchangeInFlight.set(false)
        }
    }

    /**
     * Powers the card up and returns its answer-to-reset.
     *
     * THE HOST CALLS THIS, exactly as it calls `IsoDep.connect()`. It is not
     * called from [transceive] and this class remembers nothing about having
     * called it.
     *
     * @throws TransportError.ConnectionLost if the slot is empty — a powered slot
     *   with no card answers no ATR.
     */
    public suspend fun powerOn(): ByteArray = withContext(Dispatchers.IO) {
        typed {
            val sequence = nextSequence()
            send(CCIDFrame.PC_TO_RDR_ICC_POWER_ON, sequence, CCIDFrame.AUTOMATIC_VOLTAGE, RESERVED)
            val answer = awaitAnswer(CCIDFrame.RDR_TO_PC_DATA_BLOCK, sequence)
            if (answer.dataLength == 0) {
                AndroidLog.transport.error("the reader powered the slot and the card answered no ATR")
                throw TransportError.ConnectionLost
            }
            answer.data
        }
    }

    /** Powers the card down. The host's, for the same reason [powerOn] is. */
    public suspend fun powerOff() {
        withContext(Dispatchers.IO) {
            typed {
                val sequence = nextSequence()
                send(CCIDFrame.PC_TO_RDR_ICC_POWER_OFF, sequence, RESERVED, RESERVED)
                awaitAnswer(CCIDFrame.RDR_TO_PC_SLOT_STATUS, sequence)
            }
        }
    }

    // ── Above the seam: the whole of the protocol ─────────────────────────

    /**
     * Sends one APDU, in as many blocks as it takes, and assembles the answer out
     * of as many as the reader sends back.
     *
     * BOTH DIRECTIONS OF CHAINING ARE HERE AND BOTH ARE BOUNDED. A reader that
     * asks to continue for ever is a reader this library stops talking to, for
     * the same reason `GetResponseWrapper` bounds the 61xx chain: an unbounded
     * loop driven by the other end is a denial of service written by the party
     * that does not control it.
     */
    private fun exchange(apdu: ByteArray): ByteArray {
        val perMessage = messageLength - CCIDFrame.HEADER_LENGTH
        val blocks = maxOf(1, (apdu.size + perMessage - 1) / perMessage)

        var latest = sendBlock(apdu, 0, minOf(perMessage, apdu.size), levelFor(0, blocks))
        for (index in 1 until blocks) {
            expectContinueCommand(latest)
            val offset = index * perMessage
            latest = sendBlock(apdu, offset, minOf(perMessage, apdu.size - offset), levelFor(index, blocks))
        }

        val parts = mutableListOf<ByteArray>()
        latest.appendTo(parts)
        var frames = 1
        while (latest.chainParameter == CCIDFrame.CHAIN_BEGINS_AND_CONTINUES ||
            latest.chainParameter == CCIDFrame.CHAIN_CONTINUES
        ) {
            frames++
            if (frames > MAXIMUM_RESPONSE_BLOCKS) {
                throw violation("the reader chained $frames response blocks without ending the chain")
            }
            latest = sendBlock(CCIDFrame.EMPTY, 0, 0, CCIDFrame.LEVEL_CONTINUE_RESPONSE)
            latest.appendTo(parts)
        }
        return joined(parts)
    }

    /** spec-cite USB CCID 1.1 §6.1.4 — wLevelParameter, for a command in [count] blocks. */
    private fun levelFor(index: Int, count: Int): Int = when {
        count == 1 -> CCIDFrame.LEVEL_BEGINS_AND_ENDS
        index == 0 -> CCIDFrame.LEVEL_BEGINS_AND_CONTINUES
        index == count - 1 -> CCIDFrame.LEVEL_ENDS
        else -> CCIDFrame.LEVEL_CONTINUES
    }

    private fun sendBlock(source: ByteArray, offset: Int, length: Int, level: Int): CCIDResponse {
        val sequence = nextSequence()
        send(
            messageType = CCIDFrame.PC_TO_RDR_XFR_BLOCK,
            sequence = sequence,
            specific = blockWaitingTimeoutMultiplier,
            level = level,
            source = source,
            offset = offset,
            length = length,
        )
        return awaitAnswer(CCIDFrame.RDR_TO_PC_DATA_BLOCK, sequence)
    }

    /**
     * A reader that was told a command continues must ask for the rest of it, and
     * must not send a body while doing so.
     *
     * spec-cite USB CCID 1.1 §6.2.1 — bChainParameter, the empty-body case.
     */
    private fun expectContinueCommand(response: CCIDResponse) {
        if (response.chainParameter != CCIDFrame.CHAIN_CONTINUE_COMMAND || response.dataLength != 0) {
            throw violation(
                "the reader was told the command continues, and instead of asking for the rest with an empty " +
                    "body it answered chain parameter ${response.chainParameter} with ${response.dataLength} bytes",
            )
        }
    }

    private fun send(
        messageType: Int,
        sequence: Int,
        specific: Int,
        level: Int,
        source: ByteArray = CCIDFrame.EMPTY,
        offset: Int = 0,
        length: Int = source.size,
    ) {
        val frame = CCIDFrame.message(
            messageType = messageType,
            slot = slot,
            sequence = sequence,
            specific = specific,
            level = level,
            source = source,
            offset = offset,
            length = length,
        )
        var written = 0
        var barren = 0
        while (written < frame.size) {
            val moved = link.write(frame, written, frame.size - written, timeoutMillis)
            if (moved < 0) {
                AndroidLog.transport.error("the bulk-OUT endpoint failed after $written bytes")
                throw TransportError.ConnectionLost
            }
            barren = if (moved == 0) barren + 1 else 0
            if (barren > MAXIMUM_BARREN_TRANSFERS) {
                AndroidLog.transport.error("the bulk-OUT endpoint moved no bytes in $barren transfers")
                throw TransportError.CommunicationFailed
            }
            written += moved
        }
    }

    /**
     * Reads answers until one is not a request for more time.
     *
     * A TIME EXTENSION IS NOT A FAILURE. The reader is saying the card is slow
     * and it will answer again under the same sequence number. The predecessor
     * waited on this too, and by accident: it read these two bits as a slot
     * status, called the wait a reader quirk, and looped. The wait is right; the
     * reading was not.
     */
    private fun awaitAnswer(expectedType: Int, sequence: Int): CCIDResponse {
        var extensions = 0
        while (true) {
            val response = readMessage()
            verify(response, expectedType, sequence)
            if (response.commandStatus != CCIDCommandStatus.timeExtensionRequested) {
                return response
            }
            extensions++
            if (extensions > MAXIMUM_TIME_EXTENSIONS) {
                throw violation("the reader asked for more time $extensions times without ever answering")
            }
        }
    }

    /**
     * Reads exactly one CCID message.
     *
     * SHORT READS ARE THE NORMAL CASE, NOT THE EDGE CASE. A bulk endpoint
     * delivers what fits in a packet, so a message longer than the packet size
     * arrives in pieces and the header has to be read before the length is even
     * known. The predecessor issued ONE `bulkTransfer` and sliced whatever came
     * back, which is correct exactly when the whole message fits in one transfer.
     *
     * THE ONLY ALLOCATION IS FIXED. `dwLength` is a device-supplied unsigned
     * thirty-two-bit number, so it is read into a `Long` and checked against a
     * buffer this side already sized. Nothing here allocates what the other end
     * asked for.
     */
    private fun readMessage(): CCIDResponse {
        val buffer = ByteArray(messageLength)
        var filled = fill(buffer, 0, CCIDFrame.HEADER_LENGTH)

        val declared = CCIDFrame.declaredDataLength(buffer, filled)
        val ceiling = (buffer.size - CCIDFrame.HEADER_LENGTH).toLong()
        if (declared > ceiling) {
            throw violation("the reader declared a body of $declared bytes; this link carries $ceiling")
        }

        val total = CCIDFrame.HEADER_LENGTH + declared.toInt()
        if (filled < total) {
            filled = fill(buffer, filled, total)
        }
        if (filled != total) {
            throw violation("the reader sent $filled bytes for a message that declared $total")
        }
        return CCIDFrame.parse(buffer, total)
    }

    /** Reads until [target] bytes are in [buffer], or until the link stops making progress. */
    private fun fill(buffer: ByteArray, from: Int, target: Int): Int {
        var filled = from
        var barren = 0
        while (filled < target) {
            val moved = link.read(buffer, filled, buffer.size - filled, timeoutMillis)
            if (moved < 0) {
                AndroidLog.transport.error("the bulk-IN endpoint failed after $filled bytes")
                throw TransportError.ConnectionLost
            }
            barren = if (moved == 0) barren + 1 else 0
            if (barren > MAXIMUM_BARREN_TRANSFERS) {
                AndroidLog.transport.error("the bulk-IN endpoint moved no bytes in $barren transfers")
                throw TransportError.CommunicationFailed
            }
            filled += moved
        }
        return filled
    }

    /**
     * Everything that makes an answer this library will read.
     *
     * THE TWO STATUS FIELDS ARE READ SEPARATELY, AND THE PREDECESSOR DID NOT.
     * It masked bStatus with the high two bits and called the result a slot
     * status, so a failed command read as an inactive card and a request for more
     * time read as a missing one. bmICCStatus is consulted only to EXPLAIN a
     * failure, never to cause one: a power-off succeeds and leaves the card
     * inactive, and a reader that says so is not reporting a problem.
     */
    private fun verify(response: CCIDResponse, expectedType: Int, sequence: Int) {
        if (response.messageType != expectedType) {
            throw violation(
                "the reader answered message type ${response.messageType}, not the $expectedType it was asked for",
            )
        }
        if (response.sequence != sequence) {
            throw violation("the reader answered sequence number ${response.sequence}, not the $sequence it was sent")
        }
        if (response.slot != slot) {
            throw violation("the reader answered for slot ${response.slot}, not slot $slot")
        }
        when (response.commandStatus) {
            CCIDCommandStatus.succeeded, CCIDCommandStatus.timeExtensionRequested -> Unit
            CCIDCommandStatus.failed -> throw refusal(response)
            CCIDCommandStatus.reserved -> {
                throw violation("the reader answered with a reserved command status: ${response.status}")
            }
        }
    }

    /**
     * Why the reader refused, in the only terms the taxonomy has.
     *
     * ONE ERROR CODE IS READ AND THE REST ARE LOGGED BY NUMBER. ICC_MUTE means
     * the card did not answer, which a caller can act on; the rest of the table
     * distinguishes failures a caller would treat identically, and carrying it
     * would be twenty specification values in a file whose short constant list is
     * what makes it checkable.
     */
    private fun refusal(response: CCIDResponse): TransportError {
        AndroidLog.transport.error(
            "the reader refused: status ${response.status}, error ${response.error}, icc ${response.iccStatus}",
        )
        return when {
            response.iccStatus == CCIDICCStatus.absent -> TransportError.ConnectionLost
            response.error == CCIDFrame.ERROR_ICC_MUTE -> TransportError.ConnectionLost
            response.iccStatus == CCIDICCStatus.inactive -> TransportError.NotConnected
            else -> TransportError.CommunicationFailed
        }
    }

    /**
     * The reader broke the CCID protocol, and [reason] says how.
     *
     * ONE STRING, LOGGED AND CARRIED, SO THE TWO CANNOT DRIFT. Every site that
     * detects a violation used to log a sentence and then throw a reasonless
     * `CommunicationFailed`: the diagnosis was written down and then discarded on
     * the way to the caller, so a host could not tell "this reader is broken"
     * from "the cable fell out". The log line and the error now carry the same
     * text because they are the same argument.
     *
     * WHAT COUNTS AS A VIOLATION, precisely, because the two cases must not blur:
     * the transport has READ what the reader said and found the READER'S OWN
     * stated protocol contradicted — a field disagreeing with the specification
     * or with the reader's own declaration. A link that stops delivering, a
     * refusal the reader reported correctly, and an exception from below the
     * seam are NOT violations and stay [TransportError.CommunicationFailed];
     * none of them is a statement about anybody's protocol.
     *
     * [reason] is diagnostic text. **NOTHING MAY BRANCH ON IT** — that is the
     * `errMsg == "..."` pattern both predecessors used as control flow, and
     * war-council.yaml forbids it. Every value it interpolates came off the wire
     * at run time; it carries CCID facts and never card facts.
     */
    private fun violation(reason: String): TransportError {
        AndroidLog.transport.error(reason)
        return TransportError.ProtocolViolation(reason)
    }

    private fun nextSequence(): Int = sequenceSource.incrementAndGet() and BYTE_MASK

    private fun joined(parts: List<ByteArray>): ByteArray {
        if (parts.size == 1) return parts[0]
        val out = ByteArray(parts.sumOf { it.size })
        var offset = 0
        for (part in parts) {
            part.copyInto(out, offset)
            offset += part.size
        }
        return out
    }

    /**
     * THE NET. Nothing untyped escapes, whatever a seam implementation did.
     *
     * A [TransportError] travels unchanged, because docs/API-NAMES.md §3.1 says
     * the value a caller catches is part of the contract. Cancellation travels
     * unchanged, because converting it would leave a cancelled coroutine running
     * to completion. Everything else becomes a communication failure.
     */
    private fun <T> typed(body: () -> T): T = try {
        body()
    } catch (typed: TransportError) {
        throw typed
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: Exception) {
        AndroidLog.transport.error("the CCID link raised ${failure.javaClass.name}")
        throw TransportError.CommunicationFailed
    }

    public companion object {

        /**
         * The largest command a short-form ISO 7816-4 length field can express.
         *
         * spec-cite ISO 7816-4 §5.1 — the short-form ceiling, generic to every
         * ISO 7816 card.
         */
        private const val SHORT_FORM_MAXIMUM_APDU = 261

        /**
         * The largest short-form response: the body, and the status word after
         * it.
         *
         * spec-cite ISO 7816-4 §5.1 — the short Le ceiling.
         */
        private const val SHORT_FORM_MAXIMUM_RESPONSE = 258

        /**
         * The largest extended-form command, and the largest extended-form
         * response. The same two numbers the iOS twin states for its contactless
         * link, so a reader comparing the two files finds one pair.
         *
         * spec-cite ISO 7816-4 §5.1 — the extended-form ceilings.
         */
        private const val EXTENDED_FORM_MAXIMUM_APDU = 65535

        private const val EXTENDED_FORM_MAXIMUM_RESPONSE = 65536

        /**
         * The smallest CCID message that carries a short-form APDU whole: the
         * ten-byte header, and the two hundred and sixty-one bytes an ISO 7816-4
         * short-form command can occupy.
         *
         * spec-cite USB CCID 1.1 §4.1 for the header and ISO 7816-4 §5.1 for the
         * command. A host that has read `dwMaxCCIDMessageLength` from the class
         * descriptor should pass what it found instead.
         */
        public const val DEFAULT_MESSAGE_LENGTH: Int = CCIDFrame.HEADER_LENGTH + SHORT_FORM_MAXIMUM_APDU

        /**
         * A single-slot reader has one slot and this is it.
         *
         * spec-cite USB CCID 1.1 §4.1 — bSlot.
         */
        public const val FIRST_SLOT: Int = 0

        /**
         * The per-transfer timeout, in milliseconds.
         *
         * GENEROUS ON PURPOSE. A reader waiting on a card doing elliptic-curve
         * arithmetic has not failed, and the reader has a second mechanism for
         * saying so — the time extension — which this transport already honours.
         * A host that would rather give up sooner passes its own.
         */
        public const val DEFAULT_TIMEOUT_MILLIS: Int = 10000

        /**
         * bBWI: how many block waiting times the reader should give the card
         * before it answers at all.
         *
         * spec-cite USB CCID 1.1 §6.1.4. This is the value the predecessor used
         * in production, carried across rather than invented, and it is a
         * constructor argument so a host with a slow card can raise it.
         */
        public const val DEFAULT_BLOCK_WAITING_TIMEOUT_MULTIPLIER: Int = 1

        /**
         * How many chained response blocks this transport will collect before it
         * decides the reader is never going to finish.
         *
         * A LIBRARY POLICY, NOT A SPECIFICATION VALUE, and it is here for the
         * reason `GetResponseWrapper` bounds the 61xx chain: a loop whose exit
         * condition is supplied by the other end is a loop the other end can
         * refuse to end.
         */
        private const val MAXIMUM_RESPONSE_BLOCKS = 32

        /**
         * How many times a reader may ask for more time before this transport
         * stops waiting.
         *
         * Also policy. A reader is allowed to be slow; it is not allowed to be
         * slow for ever.
         */
        private const val MAXIMUM_TIME_EXTENSIONS = 50

        /**
         * How many transfers that move nothing at all this transport will accept
         * before it decides the link has stopped.
         *
         * A bulk transfer moving zero bytes is legal and says nothing; a run of
         * them says the link is not going to make progress.
         */
        private const val MAXIMUM_BARREN_TRANSFERS = 8

        private const val BYTE_MASK = 0xFF

        private val BYTE_RANGE = 0..BYTE_MASK

        /**
         * abRFU: bytes the specification reserves and requires to be sent as
         * zero.
         *
         * spec-cite USB CCID 1.1 §6.1.1 and §6.1.2.
         */
        private const val RESERVED = 0x0000
    }
}
