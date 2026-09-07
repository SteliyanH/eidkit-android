/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit

import io.github.eidkit.core.StatusWord
import io.github.eidkit.core.TransportError
import io.github.eidkit.transport.CardTransportCapabilities
import io.github.eidkit.transport.CardTransportChain
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU
import io.github.eidkit.transport.wrappers.ExtendedLengthAdapter
import io.github.eidkit.transport.wrappers.GetResponseWrapper
import io.github.eidkit.transport.wrappers.LoggingWrapper
import io.github.eidkit.transport.wrappers.RecordingWrapper
import io.github.eidkit.transport.wrappers.ReplayTransport
import io.github.eidkit.transport.wrappers.TranscriptEntry
import io.github.eidkit.transport.wrappers.WrongLengthRetryWrapper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The decorator chain is where the ISO 7816-4 plumbing moved to — out of two
 * `send()` methods that each implemented it, differently. These are the first
 * executable tests that plumbing has on this platform.
 */
class TransportWrapperTest {

    // spec-cite ISO 7816-4 §5.1.1 (interindustry class), §7.1.1 (SELECT),
    // §7.2.3 (READ BINARY), §7.6.1 (GET RESPONSE). Published instruction bytes,
    // generic to every ISO 7816 card.
    private val interindustryClass: Byte = 0x00
    private val selectInstruction: Byte = 0xA4.toByte()
    private val readBinaryInstruction: Byte = 0xB0.toByte()
    private val getResponseInstruction: Byte = 0xC0.toByte()

    private fun readBinary(le: Int? = null) = CommandAPDU(interindustryClass, readBinaryInstruction, 0, 0, le = le)

    private fun scripted(vararg responses: ResponseAPDU) =
        ScriptedCardTransport(responses.map { ScriptedCardTransport.Exchange(it) })

    // ── 61xx: GET RESPONSE chaining ──────────────────────────────────────

    @Test
    fun theChainConcatenatesUntilTheCardStops() = runBlocking {
        // spec-cite ISO 7816-4 §5.1.3 — 61xx, "response bytes still available",
        // with SW2 saying how many. Generic to every ISO 7816 card.
        val raw = scripted(
            ResponseAPDU(bytes(1, 2), StatusWord(0x6103)),
            ResponseAPDU(bytes(3, 4, 5), StatusWord(0x6102)),
            success(bytes(6, 7)),
        )
        val response = GetResponseWrapper(raw).transceive(readBinary())

        assertArrayEquals(bytes(1, 2, 3, 4, 5, 6, 7), response.data)
        assertTrue(response.statusWord.isSuccess)

        // The follow-ups must be GET RESPONSE asking for exactly what the card
        // said was left — not a fixed size, and not the original command again.
        assertEquals(3, raw.sent.size)
        assertEquals(getResponseInstruction, raw.sent[1].ins)
        assertEquals(3, raw.sent[1].le)
        assertEquals(2, raw.sent[2].le)
    }

    @Test
    fun aChainOfExactlyOneHopStillWorks() = runBlocking {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val raw = scripted(ResponseAPDU(bytes(0xAA), StatusWord(0x6101)), success(bytes(0xBB)))
        val response = GetResponseWrapper(raw).transceive(readBinary())
        assertArrayEquals(bytes(0xAA, 0xBB), response.data)
    }

    @Test
    fun aResponseWithNothingMoreToSayIsPassedStraightBack() = runBlocking {
        val raw = scripted(success(bytes(1)))
        val response = GetResponseWrapper(raw).transceive(readBinary())
        assertEquals("no follow-up may be issued", 1, raw.sent.size)
        assertArrayEquals(bytes(1), response.data)
    }

    /**
     * THE STATUS WORD THAT ENDS A CHAIN IS THE CARD'S, NOT A SYNTHESISED
     * SUCCESS. A wrapper that rewrote a failing end-of-chain to 9000 because it
     * had collected some bytes would be deciding that a status word is not an
     * error, which is the one thing a transport must never do.
     */
    @Test
    fun aChainThatEndsInAFailureReportsTheFailure() = runBlocking {
        // spec-cite ISO 7816-4 §5.1.3, table 6 — 6982, security status not
        // satisfied. A generic interindustry status word.
        val raw = scripted(ResponseAPDU(bytes(1), StatusWord(0x6101)), ResponseAPDU(bytes(2), StatusWord(0x6982)))
        val response = GetResponseWrapper(raw).transceive(readBinary())
        assertEquals(0x6982, response.statusWord.value)
        assertArrayEquals("the bytes collected so far are still returned", bytes(1, 2), response.data)
    }

    // ── 6Cxx: the wrong-length retry ─────────────────────────────────────

    @Test
    fun theRetryResendsWithTheLengthTheCardReturned() = runBlocking {
        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, "wrong Le, use this length".
        val raw = scripted(statusOnly(0x6C40), success(bytes(0xAB)))
        val response = WrongLengthRetryWrapper(raw).transceive(readBinary(le = 0xFF))

        assertArrayEquals(bytes(0xAB), response.data)
        assertEquals(2, raw.sent.size)
        assertEquals(0x40, raw.sent[1].le)
        // Neither predecessor did this; both decoded the status word into a
        // sentence and threw. Architecture §2.4 row 5.
    }

    @Test
    fun aReturnedLengthOfZeroMeansTheShortFormMaximum() = runBlocking {
        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, wrong Le, retry with this one.
        val raw = scripted(statusOnly(0x6C00), success())
        WrongLengthRetryWrapper(raw).transceive(readBinary(le = 8))
        assertEquals(256, raw.sent[1].le)
    }

    @Test
    fun aPreEncodedCommandIsNeverRebuiltForARetry() = runBlocking {
        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, wrong Le, retry with this one.
        // A secure-messaging output carries a checksum over exactly its bytes.
        val raw = scripted(statusOnly(0x6C40))
        val command = CommandAPDU.fromRawEncoding(bytes(0x0C, 0xB0, 0x00, 0x00, 0x02, 0xAA, 0xBB, 0x00))
        val response = WrongLengthRetryWrapper(raw).transceive(command)

        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, the status word this wrapper is
        // about, reaching the caller because it could not be acted on.
        assertEquals(0x6C40, response.statusWord.value)
        assertEquals("the 6C must surface rather than provoke a rebuild", 1, raw.sent.size)
    }

    // ── Extended length negotiation ──────────────────────────────────────

    @Test
    fun aCommandTheLinkCannotCarryIsRefused() = runBlocking {
        val raw = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(success())),
            CardTransportCapabilities(maxCommandLength = 8, maxResponseLength = 256, supportsExtendedLength = false),
        )
        val command = CommandAPDU(interindustryClass, selectInstruction, 0, 0, data = filler(size = 32))
        try {
            ExtendedLengthAdapter(raw).transceive(command)
            fail("expected the adapter to refuse a command the link cannot carry")
        } catch (expected: TransportError.CommandTooLong) {
            assertEquals(32, expected.length)
            assertEquals(8, expected.maximum)
        }
        assertEquals("nothing may reach the card", 0, raw.sent.size)
    }

    @Test
    fun theBoundaryIsExactlyTheAdvertisedMaximum() = runBlocking {
        val capabilities =
            CardTransportCapabilities(maxCommandLength = 16, maxResponseLength = 256, supportsExtendedLength = false)
        val atLimit = ScriptedCardTransport(listOf(ScriptedCardTransport.Exchange(success())), capabilities)
        ExtendedLengthAdapter(atLimit).transceive(
            CommandAPDU(interindustryClass, selectInstruction, 0, 0, data = filler(size = 16)),
        )
        assertEquals("a command of exactly the maximum goes through", 1, atLimit.sent.size)

        val overLimit = ScriptedCardTransport(listOf(ScriptedCardTransport.Exchange(success())), capabilities)
        try {
            ExtendedLengthAdapter(overLimit).transceive(
                CommandAPDU(interindustryClass, selectInstruction, 0, 0, data = filler(size = 17)),
            )
            fail("expected the boundary-plus-one command to be refused")
        } catch (expected: TransportError.CommandTooLong) {
            assertEquals(17, expected.length)
        }
    }

    @Test
    fun anExtendedExpectedLengthIsClampedOnAShortOnlyLink() = runBlocking {
        val raw = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(success(bytes(1)))),
            CardTransportCapabilities(maxCommandLength = 255, maxResponseLength = 256, supportsExtendedLength = false),
        )
        ExtendedLengthAdapter(raw).transceive(readBinary(le = 65536))
        assertEquals(256, raw.sent.first().le)
    }

    @Test
    fun anExtendedExpectedLengthIsLeftAloneOnALinkThatCarriesIt() = runBlocking {
        val raw = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(success(bytes(1)))),
            CardTransportCapabilities(
                maxCommandLength = 65535,
                maxResponseLength = 65536,
                supportsExtendedLength = true,
            ),
        )
        ExtendedLengthAdapter(raw).transceive(readBinary(le = 65536))
        assertEquals("a capable link must not be clamped", 65536, raw.sent.first().le)
    }

    @Test
    fun aPreEncodedCommandIsNeverClamped() = runBlocking {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val raw = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(success())),
            CardTransportCapabilities(maxCommandLength = 255, maxResponseLength = 256, supportsExtendedLength = false),
        )
        val command = CommandAPDU.fromRawEncoding(bytes(0x0C, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00))
        ExtendedLengthAdapter(raw).transceive(command)
        assertArrayEquals(
            "the finished bytes must reach the card untouched",
            command.rawEncoding,
            raw.sent.first().rawEncoding,
        )
    }

    // ── Logging ──────────────────────────────────────────────────────────

    @Test
    fun theLoggingWrapperChangesNothingItObserves() = runBlocking {
        val raw = scripted(success(bytes(1, 2)))
        val response = LoggingWrapper(raw).transceive(readBinary(le = 4))
        assertArrayEquals(bytes(1, 2), response.data)
        assertEquals(1, raw.sent.size)
    }

    @Test
    fun theLoggingWrapperRethrowsTheSameFailure() = runBlocking {
        val raw = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange.failing(TransportError.ConnectionLost)),
        )
        try {
            LoggingWrapper(raw).transceive(readBinary())
            fail("the failure must propagate")
        } catch (expected: TransportError) {
            assertTrue("observed, never converted", expected is TransportError.ConnectionLost)
        }
    }

    // ── Recording and replay ─────────────────────────────────────────────

    @Test
    fun recordAndReplayRoundTrip() = runBlocking {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val raw = scripted(success(bytes(0xDE)), success(bytes(0xAD)))
        val recorder = RecordingWrapper(raw)
        val first = CommandAPDU(interindustryClass, selectInstruction, 0x08, 0x00, data = bytes(1, 2))
        val second = readBinary(le = 4)
        recorder.transceive(first)
        recorder.transceive(second)

        val replay = ReplayTransport(recorder.transcript, raw.capabilities)
        assertArrayEquals(bytes(0xDE), replay.transceive(first).data)
        assertArrayEquals(bytes(0xAD), replay.transceive(second).data)
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        assertEquals(0, replay.remaining)
    }

    @Test
    fun aFailedExchangeIsNotRecorded() = runBlocking {
        val raw = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange.failing(TransportError.ConnectionLost)),
        )
        val recorder = RecordingWrapper(raw)
        try {
            recorder.transceive(readBinary())
            fail("the failure must propagate")
        } catch (expected: TransportError.ConnectionLost) {
            assertTrue(expected.message!!.isNotEmpty())
        }
        assertEquals("a transcript entry with no response replays to nothing", 0, recorder.transcript.size)
    }

    @Test
    fun replayRefusesADivergentCommand() = runBlocking {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val recorded = CommandAPDU(interindustryClass, selectInstruction, 0x00, 0x0C)
        val replay = ReplayTransport(
            listOf(TranscriptEntry(recorded.serialize(), success().rawEncoding)),
            CardTransportCapabilities(65535, 65536, true),
        )
        try {
            replay.transceive(readBinary())
            fail("expected the divergence to be reported")
        } catch (expected: TransportError.MalformedCommand) {
            assertTrue(expected.reason.contains("divergence"))
        }
        // The cursor advanced anyway, so a diverging replay stops rather than
        // retrying the same position forever.
        assertEquals(0, replay.remaining)
    }

    @Test
    fun replayRefusesToAnswerPastTheEndOfItsTranscript() = runBlocking {
        val replay = ReplayTransport(emptyList(), CardTransportCapabilities(65535, 65536, true))
        try {
            replay.transceive(readBinary())
            fail("an exhausted transcript is not a card")
        } catch (expected: TransportError) {
            assertTrue(expected is TransportError.NotConnected)
        }
    }

    // ── The assembled decorator stack ────────────────────────────────────
    //
    // The stack is assembled here by hand rather than through
    // `CardTransportChain`, and the reason is a boundary rather than a
    // preference: the chain always contains the secure messaging stage, whose
    // `transceive` is a Wave 3 stub. The ORDER of the stages the chain builds is
    // pinned structurally by `NotYetPortedTest`; what is pinned here is what the
    // stages that exist DO when they are stacked in that order.

    private fun stack(raw: ScriptedCardTransport): RecordingWrapper =
        RecordingWrapper(WrongLengthRetryWrapper(GetResponseWrapper(ExtendedLengthAdapter(raw))))

    @Test
    fun theRecorderSeesOneLogicalExchangeWhereTheCardSawThree() = runBlocking {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        // The recorder sits ABOVE the 61xx wrapper, so a chained read is one
        // transcript entry and not three. Recording below it would capture the
        // plumbing rather than the conversation.
        val raw = scripted(ResponseAPDU(bytes(0x0A), StatusWord(0x6101)), success(bytes(0x0B)))
        val recorder = stack(raw)
        val response = recorder.transceive(readBinary())

        assertArrayEquals(bytes(0x0A, 0x0B), response.data)
        assertEquals(2, raw.sent.size)
        assertEquals(1, recorder.transcript.size)
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        assertArrayEquals(
            "the entry records the LOGICAL response, reassembled",
            bytes(0x0A, 0x0B, 0x90, 0x00),
            recorder.transcript.first().response,
        )
    }

    @Test
    fun theLengthAdapterIsInnermostAndStillRefusesBeforeTheCard() = runBlocking {
        val raw = ScriptedCardTransport(
            listOf(ScriptedCardTransport.Exchange(success())),
            CardTransportCapabilities(maxCommandLength = 4, maxResponseLength = 256, supportsExtendedLength = false),
        )
        val recorder = stack(raw)
        try {
            recorder.transceive(
                CommandAPDU(interindustryClass, selectInstruction, 0, 0, data = filler(size = 8)),
            )
            fail("the innermost wrapper must still be reached")
        } catch (expected: TransportError.CommandTooLong) {
            assertEquals(4, expected.maximum)
        }
        assertEquals(0, raw.sent.size)
        assertEquals("a refused command is not a transcript entry", 0, recorder.transcript.size)
    }

    @Test
    fun theRetryAndTheChainCompose() = runBlocking {
        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, wrong Le, retry with this one.
        // A 6Cxx answered by a retry that then chains: both wrappers act, in
        // the order the stack puts them in, and the caller sees one response.
        val raw = scripted(
            statusOnly(0x6C10),
            ResponseAPDU(bytes(1), StatusWord(0x6101)),
            success(bytes(2)),
        )
        val response = stack(raw).transceive(readBinary(le = 4))
        assertArrayEquals(bytes(1, 2), response.data)
        assertEquals(0x10, raw.sent[1].le)
        assertEquals(3, raw.sent.size)
    }

    @Test
    fun theChainStartsWithAnInertSecureMessagingStageAndNoRecorder() {
        val chain = CardTransportChain(scripted(success()), recording = false, logging = false)
        assertNull("no recorder unless recording was asked for", chain.recorder)
        assertTrue("inert until PACE installs keys", !chain.secureMessaging.isEstablished)
    }
}
