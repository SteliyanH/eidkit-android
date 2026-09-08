/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.answer
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.bodyOf
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.byte7Of
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.ccidMessage
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.levelOf
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.messageTypeOf
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.sequenceOf
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.slotOf
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CommandAPDU
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Modifier

/**
 * `CCIDCardTransport`, entirely above the seam.
 *
 * THE PREDECESSOR'S TWENTY-SEVEN KILOBYTES HAD NO TESTS, and
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §9 risk 3 called it the riskiest file of
 * the port for exactly that reason. What is asserted here is everything that
 * file decided: frames, lengths, sequence numbers, both directions of chaining,
 * short reads, the time-extension wait, the two status fields it conflated, and
 * every mapping onto `TransportError`.
 *
 * HOSTILE INPUT IS THE POINT. These bytes come from hardware nobody in this
 * repository controls, over a bus anyone can plug anything into, so a reader
 * that lies about a length, echoes the wrong sequence number, answers for
 * another slot, sends more than it declared or asks for more time until the sun
 * burns out is not an exotic case — it is the case this file exists for.
 */
class CCIDCardTransportTest {

    private fun command(bodySize: Int = 0) = CommandAPDU(
        cla = NEUTRAL,
        ins = NEUTRAL,
        p1 = NEUTRAL,
        p2 = NEUTRAL,
        data = if (bodySize == 0) null else ByteArray(bodySize) { it.toByte() },
    )

    // ── Capabilities: advertised, never assumed ──────────────────────────

    @Test
    fun aReaderIsShortFormOnlyUnlessTheHostSaysOtherwise() {
        val capabilities = CCIDCardTransport(FakeCCIDBulkLink()).capabilities
        assertEquals(261, capabilities.maxCommandLength)
        assertEquals(258, capabilities.maxResponseLength)
        assertTrue(!capabilities.supportsExtendedLength)
    }

    @Test
    fun extendedLengthIsAdvertisedWhenTheHostHasReadTheDescriptor() {
        val capabilities = CCIDCardTransport(FakeCCIDBulkLink(), supportsExtendedLength = true).capabilities
        assertEquals(65535, capabilities.maxCommandLength)
        assertEquals(65536, capabilities.maxResponseLength)
        assertTrue(capabilities.supportsExtendedLength)
    }

    /** A USB reader can be unplugged and a card can be pulled out of it. */
    @Test
    fun aUsbReaderIsAlwaysRemovable() {
        assertTrue(CCIDCardTransport(FakeCCIDBulkLink()).capabilities.isRemovable)
    }

    @Test
    fun aNonsenseConfigurationIsRefusedAtConstruction() {
        val link = FakeCCIDBulkLink()
        val attempts = listOf<() -> Unit>(
            { CCIDCardTransport(link, messageLength = CCIDFrame.HEADER_LENGTH) },
            { CCIDCardTransport(link, slot = -1) },
            { CCIDCardTransport(link, slot = 256) },
            { CCIDCardTransport(link, timeoutMillis = 0) },
            { CCIDCardTransport(link, blockWaitingTimeoutMultiplier = 256) },
        )
        for (attempt in attempts) {
            try {
                attempt()
                throw AssertionError("a nonsense configuration was accepted")
            } catch (expected: IllegalArgumentException) {
                assertTrue(expected.message.orEmpty().isNotEmpty())
            }
        }
    }

    // ── The happy path ───────────────────────────────────────────────────

    @Test
    fun theCommandGoesOutAsATransferBlockCarryingTheEncodedApdu() {
        val link = FakeCCIDBulkLink()
        val apdu = command(bodySize = 6)
        runBlocking { CCIDCardTransport(link, slot = 2).transceive(apdu) }

        assertEquals(1, link.commands.size)
        val sent = link.commands[0]
        assertEquals(CCIDFrame.PC_TO_RDR_XFR_BLOCK, sent.messageTypeOf())
        assertEquals(2, sent.slotOf())
        assertEquals(CCIDFrame.LEVEL_BEGINS_AND_ENDS, sent.levelOf())
        assertArrayEquals(apdu.serialize(), sent.bodyOf())
    }

    @Test
    fun theCardsAnswerBecomesABodyAndAStatusWord() {
        val payload = ByteArray(9) { it.toByte() }
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), body = payload)) }
        val response = runBlocking { CCIDCardTransport(link).transceive(command()) }
        val split = payload.size - 2
        assertArrayEquals(payload.copyOfRange(0, split), response.data)
        assertEquals(payload[split], response.sw1)
        assertEquals(payload[split + 1], response.sw2)
    }

    @Test
    fun sequenceNumbersAdvanceOnEveryMessage() {
        val link = FakeCCIDBulkLink()
        val transport = CCIDCardTransport(link)
        val exchanges = 4
        runBlocking { repeat(exchanges) { transport.transceive(command()) } }
        assertEquals((0 until exchanges).toList(), link.commands.map { it.sequenceOf() })
    }

    /**
     * bSeq is ONE BYTE, so it wraps at two hundred and fifty-six. The predecessor
     * took its counter modulo two hundred and fifty-five, which skips a value the
     * field can hold.
     */
    @Test
    fun sequenceNumbersWrapAtTwoHundredAndFiftySix() {
        val link = FakeCCIDBulkLink()
        val transport = CCIDCardTransport(link)
        runBlocking { repeat(WRAP + 2) { transport.transceive(command()) } }
        val numbers = link.commands.map { it.sequenceOf() }
        assertEquals(0, numbers[0])
        assertEquals(WRAP - 1, numbers[WRAP - 1])
        assertEquals(0, numbers[WRAP])
        assertEquals(1, numbers[WRAP + 1])
        assertTrue("every sequence number must fit one byte", numbers.all { it in 0 until WRAP })
    }

    // ── Chunking, both directions ────────────────────────────────────────

    /**
     * A COMMAND LONGER THAN ONE MESSAGE IS CHAINED, and the levels say which
     * block is which.
     *
     * spec-cite USB CCID 1.1 §6.1.4 — wLevelParameter.
     */
    @Test
    fun aCommandLongerThanOneMessageIsSentInChainedBlocks() {
        val link = FakeCCIDBulkLink()
        link.answering = { sent ->
            val level = sent.levelOf()
            val continuing = level == CCIDFrame.LEVEL_BEGINS_AND_CONTINUES || level == CCIDFrame.LEVEL_CONTINUES
            listOf(
                if (continuing) {
                    answer(
                        sequence = sent.sequenceOf(),
                        chain = CCIDFrame.CHAIN_CONTINUE_COMMAND,
                        body = ByteArray(0),
                    )
                } else {
                    answer(sequence = sent.sequenceOf())
                },
            )
        }
        val apdu = command(bodySize = 6)
        val encoded = apdu.serialize()
        runBlocking { CCIDCardTransport(link, messageLength = CCIDFrame.HEADER_LENGTH + 4).transceive(apdu) }

        assertEquals(3, link.commands.size)
        assertEquals(
            listOf(
                CCIDFrame.LEVEL_BEGINS_AND_CONTINUES,
                CCIDFrame.LEVEL_CONTINUES,
                CCIDFrame.LEVEL_ENDS,
            ),
            link.commands.map { it.levelOf() },
        )
        val reassembled = link.commands.fold(ByteArray(0)) { all, one -> all + one.bodyOf() }
        assertArrayEquals("the chained blocks must reassemble into the command", encoded, reassembled)
        assertTrue("every block must fit one message", link.commands.all { it.bodyOf().size <= 4 })
    }

    @Test
    fun aReaderThatDoesNotAskForTheRestOfACommandIsRefused() {
        val link = FakeCCIDBulkLink()
        // It answers the first block as though the command were complete.
        link.answering = { listOf(answer(sequence = it.sequenceOf())) }
        assertViolation("the reader was told the command continues") {
            CCIDCardTransport(link, messageLength = CCIDFrame.HEADER_LENGTH + 4)
                .transceive(command(bodySize = 6))
        }
    }

    @Test
    fun aReaderThatSendsABodyWhileAskingForTheRestIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(
                answer(
                    sequence = it.sequenceOf(),
                    chain = CCIDFrame.CHAIN_CONTINUE_COMMAND,
                    body = ByteArray(3),
                ),
            )
        }
        assertViolation("it answered chain parameter ${CCIDFrame.CHAIN_CONTINUE_COMMAND} with 3 bytes") {
            CCIDCardTransport(link, messageLength = CCIDFrame.HEADER_LENGTH + 4)
                .transceive(command(bodySize = 6))
        }
    }

    /** spec-cite USB CCID 1.1 §6.2.1 — bChainParameter, the response half. */
    @Test
    fun aChainedResponseIsAssembledInOrder() {
        val first = ByteArray(4) { it.toByte() }
        val second = ByteArray(3) { (it + first.size).toByte() }
        val link = FakeCCIDBulkLink()
        var block = 0
        link.answering = { sent ->
            block++
            listOf(
                if (block == 1) {
                    answer(
                        sequence = sent.sequenceOf(),
                        chain = CCIDFrame.CHAIN_BEGINS_AND_CONTINUES,
                        body = first,
                    )
                } else {
                    answer(sequence = sent.sequenceOf(), chain = CCIDFrame.CHAIN_ENDS, body = second)
                },
            )
        }
        val response = runBlocking { CCIDCardTransport(link).transceive(command()) }
        val whole = first + second
        assertArrayEquals(whole.copyOfRange(0, whole.size - 2), response.data)
        // The continuation asks for the rest with an empty body.
        assertEquals(CCIDFrame.LEVEL_CONTINUE_RESPONSE, link.commands[1].levelOf())
        assertEquals(0, link.commands[1].bodyOf().size)
    }

    /**
     * A loop whose exit condition is supplied by the other end is a loop the
     * other end can refuse to end. `GetResponseWrapper` bounds the 61xx chain for
     * the same reason.
     */
    @Test
    fun aResponseChainThatNeverEndsIsBounded() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(answer(sequence = it.sequenceOf(), chain = CCIDFrame.CHAIN_CONTINUES, body = ByteArray(2)))
        }
        assertViolation("response blocks without ending the chain") {
            CCIDCardTransport(link).transceive(command())
        }
        assertTrue("the chain must have been stopped", link.commands.size < WRAP)
    }

    // ── Short reads and a link that stops ────────────────────────────────

    /**
     * SHORT READS ARE THE NORMAL CASE. A bulk endpoint delivers what fits in a
     * packet, so a message arrives in pieces and the header has to be read before
     * the length is known. The predecessor issued ONE `bulkTransfer` and sliced
     * whatever came back.
     */
    @Test
    fun aReaderThatDeliversOneByteAtATimeIsStillRead() {
        val payload = ByteArray(9) { it.toByte() }
        val link = FakeCCIDBulkLink(readChunk = 1, writeChunk = 1)
        link.answering = { listOf(answer(sequence = it.sequenceOf(), body = payload)) }
        val response = runBlocking { CCIDCardTransport(link).transceive(command(bodySize = 5)) }
        assertArrayEquals(payload.copyOfRange(0, payload.size - 2), response.data)
    }

    @Test
    fun aReaderThatMovesNothingForEverIsGivenUpOn() {
        val link = FakeCCIDBulkLink()
        link.answering = { emptyList() }
        assertSame(
            TransportError.CommunicationFailed,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    @Test
    fun aFailedBulkOutTransferIsAConnectionLoss() {
        val link = FakeCCIDBulkLink()
        link.writeFailure = FakeCCIDBulkLink.DEVICE_GONE
        assertSame(
            TransportError.ConnectionLost,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    @Test
    fun aFailedBulkInTransferIsAConnectionLoss() {
        val link = FakeCCIDBulkLink()
        link.readFailure = FakeCCIDBulkLink.DEVICE_GONE
        assertSame(
            TransportError.ConnectionLost,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    /** The reader is unplugged after the header has arrived and before the body has. */
    @Test
    fun aDeviceThatDisappearsPartWayThroughAMessageIsAConnectionLoss() {
        val link = FakeCCIDBulkLink(readChunk = 4)
        link.answering = { listOf(answer(sequence = it.sequenceOf(), body = ByteArray(8))) }
        link.readsBeforeTheDeviceDisappears = 2
        assertSame(
            TransportError.ConnectionLost,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    // ── Malformed frames ─────────────────────────────────────────────────

    /**
     * dwLength IS DEVICE-SUPPLIED AND UNSIGNED. Nothing here allocates what the
     * other end asked for: the buffer is sized by this side and the declared
     * length is compared against it.
     */
    @Test
    fun aDeclaredLengthThisLinkCannotCarryIsRefusedWithoutAllocating() {
        for (lie in listOf(0xFFFFFFFFL, 0x7FFFFFFFL, 400L)) {
            val link = FakeCCIDBulkLink()
            link.answering = {
                listOf(answer(sequence = it.sequenceOf(), body = ByteArray(2), declaredLength = lie))
            }
            assertViolation("the reader declared a body of $lie bytes") {
                CCIDCardTransport(link).transceive(command())
            }
        }
    }

    @Test
    fun aReaderThatSendsMoreThanItDeclaredIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(answer(sequence = it.sequenceOf(), body = ByteArray(8), declaredLength = 2))
        }
        assertViolation("for a message that declared") {
            CCIDCardTransport(link).transceive(command())
        }
    }

    @Test
    fun aReaderThatDeclaresMoreThanItSendsIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(answer(sequence = it.sequenceOf(), body = ByteArray(2), declaredLength = 40))
        }
        assertSame(
            TransportError.CommunicationFailed,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    @Test
    fun aMessageTypeNobodyAskedForIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(answer(sequence = it.sequenceOf(), type = CCIDFrame.RDR_TO_PC_SLOT_STATUS))
        }
        assertViolation("answered message type ${CCIDFrame.RDR_TO_PC_SLOT_STATUS}") {
            CCIDCardTransport(link).transceive(command())
        }
    }

    /** The reader answered somebody else's command. */
    @Test
    fun aSequenceNumberThatDoesNotMatchIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf() + 1)) }
        assertViolation("answered sequence number") {
            CCIDCardTransport(link).transceive(command())
        }
    }

    @Test
    fun anAnswerForAnotherSlotIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), slot = 5)) }
        assertViolation("answered for slot 5, not slot 1") {
            CCIDCardTransport(link, slot = 1).transceive(command())
        }
    }

    @Test
    fun aMessageThatStopsPartWayThroughItsHeaderIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(ccidMessage(CCIDFrame.RDR_TO_PC_DATA_BLOCK, it.sequenceOf()).copyOfRange(0, 6)) }
        val failure = failureOf { CCIDCardTransport(link).transceive(command()) }
        // Six bytes arrived and then the reader stopped, which this link reports
        // as a link that made no progress rather than as a short message.
        assertSame(TransportError.CommunicationFailed, failure)
    }

    // ── The two status fields ────────────────────────────────────────────

    @Test
    fun aFailedCommandWithNoCardInTheSlotIsAConnectionLoss() {
        assertSame(TransportError.ConnectionLost, refusal(iccStatus = ABSENT, error = 0))
    }

    @Test
    fun aFailedCommandWithACardThatDidNotAnswerIsAConnectionLoss() {
        assertSame(TransportError.ConnectionLost, refusal(iccStatus = ACTIVE, error = CCIDFrame.ERROR_ICC_MUTE))
    }

    @Test
    fun aFailedCommandOnAnUnpoweredCardIsNotConnected() {
        assertSame(TransportError.NotConnected, refusal(iccStatus = INACTIVE, error = 0))
    }

    @Test
    fun aFailedCommandTheReaderDoesNotExplainIsACommunicationFailure() {
        assertSame(TransportError.CommunicationFailed, refusal(iccStatus = ACTIVE, error = 0))
    }

    @Test
    fun aReservedCommandStatusIsRefused() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), commandStatus = RESERVED_STATUS)) }
        assertViolation("a reserved command status") {
            CCIDCardTransport(link).transceive(command())
        }
    }

    /**
     * A TIME EXTENSION IS NOT A FAILURE. The reader is saying the card is slow and
     * it will answer again under the same sequence number. The predecessor waited
     * on this too — by accident, having read the bits as a slot status and called
     * the wait a reader quirk.
     */
    @Test
    fun aRequestForMoreTimeIsWaitedOnAndIsNotAFailure() {
        val payload = ByteArray(5) { it.toByte() }
        val link = FakeCCIDBulkLink()
        link.answering = { sent ->
            List(3) { answer(sequence = sent.sequenceOf(), commandStatus = MORE_TIME, body = ByteArray(0)) } +
                answer(sequence = sent.sequenceOf(), body = payload)
        }
        val response = runBlocking { CCIDCardTransport(link).transceive(command()) }
        assertArrayEquals(payload.copyOfRange(0, payload.size - 2), response.data)
        // One command went out; the three extensions were answers to it.
        assertEquals(1, link.commands.size)
    }

    @Test
    fun aReaderThatAsksForMoreTimeForEverIsGivenUpOn() {
        val link = FakeCCIDBulkLink()
        link.answering = { sent ->
            List(WRAP) { answer(sequence = sent.sequenceOf(), commandStatus = MORE_TIME, body = ByteArray(0)) }
        }
        assertViolation("asked for more time") {
            CCIDCardTransport(link).transceive(command())
        }
        assertTrue("the wait must have been stopped", link.pending > 0)
    }

    /**
     * A CARD STATUS IS NOT A COMMAND STATUS. A power-off succeeds and leaves the
     * card present and unpowered; the predecessor's reading would have called
     * that a failure.
     */
    @Test
    fun aSuccessfulCommandOnAnUnpoweredCardIsNotAFailure() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(answer(sequence = it.sequenceOf(), iccStatus = INACTIVE, type = CCIDFrame.RDR_TO_PC_SLOT_STATUS))
        }
        runBlocking { CCIDCardTransport(link).powerOff() }
        assertEquals(CCIDFrame.PC_TO_RDR_ICC_POWER_OFF, link.commands[0].messageTypeOf())
    }

    // ── Power, which is the host's ───────────────────────────────────────

    @Test
    fun poweringOnReturnsTheAnswerToReset() {
        val atr = ByteArray(11) { it.toByte() }
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), body = atr)) }
        val returned = runBlocking { CCIDCardTransport(link).powerOn() }
        assertArrayEquals(atr, returned)
        assertEquals(CCIDFrame.PC_TO_RDR_ICC_POWER_ON, link.commands[0].messageTypeOf())
        assertEquals("a power-on carries no body", 0, link.commands[0].bodyOf().size)
        assertEquals(CCIDFrame.AUTOMATIC_VOLTAGE, link.commands[0].byte7Of())
    }

    @Test
    fun poweringOnAnEmptySlotIsAConnectionLoss() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), body = ByteArray(0))) }
        assertSame(TransportError.ConnectionLost, failureOf { CCIDCardTransport(link).powerOn() })
    }

    // ── Refusals above the link ──────────────────────────────────────────

    @Test
    fun aCommandLongerThanAdvertisedIsRefusedBeforeAnythingIsSent() {
        val link = FakeCCIDBulkLink()
        val apdu = command(bodySize = 300)
        val failure = failureOf { CCIDCardTransport(link).transceive(apdu) }
        assertEquals(261, (failure as TransportError.CommandTooLong).maximum)
        assertTrue("nothing must have reached the reader", link.commands.isEmpty())
    }

    @Test
    fun aTransportErrorFromAHostsOwnLinkReachesTheCallerUnchanged() {
        val link = object : CCIDBulkLink {
            override fun write(frame: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int =
                throw TransportError.ReadingUnavailable

            override fun read(into: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int = 0
        }
        assertSame(
            TransportError.ReadingUnavailable,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    @Test
    fun anyOtherFailureFromAHostsOwnLinkBecomesACommunicationFailure() {
        val link = object : CCIDBulkLink {
            override fun write(frame: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int =
                throw IllegalStateException("this connection was closed")

            override fun read(into: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int = 0
        }
        assertSame(
            TransportError.CommunicationFailed,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    @Test
    fun cancellationIsNotConvertedIntoALinkFailure() {
        val link = object : CCIDBulkLink {
            override fun write(frame: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int =
                throw CancellationException("the host backed out")

            override fun read(into: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int = 0
        }
        assertTrue(failureOf { CCIDCardTransport(link).transceive(command()) } is CancellationException)
    }

    // ── ByteArray, and §1.1 ──────────────────────────────────────────────

    @Test
    fun byteArraysAreCopiedInAndOutAtTheSeam() {
        val payload = ByteArray(9) { it.toByte() }
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), body = payload)) }
        val transport = CCIDCardTransport(link)
        val response = runBlocking { transport.transceive(command()) }
        val before = response.data
        payload.fill(-1)
        assertArrayEquals("the reader's buffer reached into a response a caller was holding", before, response.data)
        assertNotSame(response.data, response.data)
    }

    @Test
    fun theAnswerToResetIsCopiedOut() {
        val atr = ByteArray(6) { it.toByte() }
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), body = atr)) }
        val returned = runBlocking { CCIDCardTransport(link).powerOn() }
        assertNotSame(atr, returned)
    }

    /**
     * THIS CLASS CARRIES NO ASSERTION (docs/API-NAMES.md §1.1). It holds no
     * platform handle, so it makes no claim about Android — the third assertion
     * is `UsbCCIDBulkLink`'s, below the seam. Its one mutable
     * thing is the sequence source, and it is an `AtomicInteger` — an
     * already-safe type — held in a final field.
     */
    @Test
    fun theTransportAddsNoMutableStateBeyondItsAtomicSequenceSource() {
        val mutable = CCIDCardTransport::class.java.declaredFields
            .filterNot { it.isSynthetic }
            .filterNot { Modifier.isStatic(it.modifiers) }
            .filterNot { Modifier.isFinal(it.modifiers) }
        assertTrue("CCIDCardTransport grew a mutable field: $mutable", mutable.isEmpty())
    }

    /**
     * Asserts a CCID PROTOCOL VIOLATION and the reason it must carry.
     *
     * THE REASON IS THE POINT OF THE CASE, so it is asserted and not skipped.
     * Before `ProtocolViolation` existed, every one of these arrived as one
     * reasonless `CommunicationFailed` and a host could not tell "this reader is
     * broken" from "the cable fell out". A test that checked only the TYPE would
     * pass against nine sites that all said nothing.
     *
     * The match is on [fragment] rather than the whole sentence: it pins the
     * FIELD that disagreed and the value the reader supplied, which is the
     * contract, without pinning the prose around it. Nothing in the library
     * branches on this string and nothing here suggests anything should.
     */
    private fun assertViolation(fragment: String, body: suspend () -> Unit): TransportError.ProtocolViolation {
        val failure = failureOf(body)
        assertTrue(
            "expected a ProtocolViolation naming what the reader did, got ${failure::class.simpleName}: $failure",
            failure is TransportError.ProtocolViolation,
        )
        val violation = failure as TransportError.ProtocolViolation
        assertTrue(
            "the reason must name what the reader did; wanted a mention of \"$fragment\", got \"${violation.reason}\"",
            violation.reason.contains(fragment),
        )
        return violation
    }

    private fun refusal(iccStatus: Int, error: Int): Throwable {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(
                answer(
                    sequence = it.sequenceOf(),
                    iccStatus = iccStatus,
                    commandStatus = FAILED_STATUS,
                    error = error,
                    body = ByteArray(0),
                ),
            )
        }
        return failureOf { CCIDCardTransport(link).transceive(command()) }
    }

    private companion object {
        /** No test here cares what a command header says, so none of them is a value. */
        const val NEUTRAL: Byte = 0

        /** bSeq is one byte, so it wraps here. */
        const val WRAP = 256

        /** spec-cite USB CCID 1.1 §6.2.6 — bmICCStatus: present and active. */
        const val ACTIVE = 0

        /** spec-cite USB CCID 1.1 §6.2.6 — bmICCStatus: present and unpowered. */
        const val INACTIVE = 1

        /** spec-cite USB CCID 1.1 §6.2.6 — bmICCStatus: the slot is empty. */
        const val ABSENT = 2

        /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus: the reader refused. */
        const val FAILED_STATUS = 1

        /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus: the reader wants longer. */
        const val MORE_TIME = 2

        /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus: reserved, and never valid. */
        const val RESERVED_STATUS = 3
    }

    private fun failureOf(body: suspend () -> Unit): Throwable = try {
        runBlocking { body() }
        throw AssertionError("expected a failure and none was raised")
    } catch (failure: Throwable) {
        if (failure is AssertionError) throw failure
        failure
    }
}
