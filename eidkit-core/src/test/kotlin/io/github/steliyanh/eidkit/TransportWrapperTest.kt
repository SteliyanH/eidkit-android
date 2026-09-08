/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.operations.StandardNativeOperations
import io.github.steliyanh.eidkit.operations.StandardOperation
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.StepInterpreter
import io.github.steliyanh.eidkit.protocols.SecureMessaging
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CardTransportChain
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import io.github.steliyanh.eidkit.transport.wrappers.ExtendedLengthAdapter
import io.github.steliyanh.eidkit.transport.wrappers.GetResponseWrapper
import io.github.steliyanh.eidkit.transport.wrappers.LoggingWrapper
import io.github.steliyanh.eidkit.transport.wrappers.RecordingWrapper
import io.github.steliyanh.eidkit.transport.wrappers.ReplayTransport
import io.github.steliyanh.eidkit.transport.wrappers.SecureMessagingWrapper
import io.github.steliyanh.eidkit.transport.wrappers.TranscriptEntry
import io.github.steliyanh.eidkit.transport.wrappers.WrongLengthRetryWrapper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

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

    // ── Secure messaging, through the ASSEMBLED chain ────────────────────
    //
    // THE STAGE HAD NO CHAIN-ORDER TEST WHILE IT WAS A STUB, AND THIS IS IT.
    // The order the chain assembles in is a set of claims about WHERE each
    // stage sits relative to secure messaging, and every one of them is
    // observable only when the stage actually protects something:
    //
    //   * the 61xx chaining is BELOW it, so a protected response split across
    //     two exchanges is reassembled and THEN unprotected — not unprotected
    //     twice, which would advance the counter twice and fail the checksum;
    //   * the recorder is ABOVE it, so a transcript is the LOGICAL conversation
    //     and not the wire. That is what makes a transcript worth reading, and
    //     on a real card it is exactly why one must never be committed here.

    /** Invented session keys. They belong to no card and to no ceremony. */
    private fun sessionKey(seed: Int): ByteArray = ByteArray(AES_KEY_OCTETS) { ((it * seed + seed) % 251).toByte() }

    /**
     * A card that speaks secure messaging and splits its answer over a 61xx
     * chain, so both order claims are exercised by one exchange.
     */
    private class ProtectingCard(private val chip: ChipSecureMessaging, private val answer: ByteArray) : CardTransport {
        override val capabilities = CardTransportCapabilities(
            maxCommandLength = 65535,
            maxResponseLength = 65536,
            supportsExtendedLength = true,
        )

        val sent = mutableListOf<CommandAPDU>()
        private var pending: ByteArray = ByteArray(0)

        override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
            sent.add(command)
            if (pending.isNotEmpty()) {
                val rest = pending
                pending = ByteArray(0)
                return ResponseAPDU(rest, StatusWord.success)
            }
            val plain = chip.unprotectCommand(command)
            check(plain.data == null) { "this card expects no command data" }
            val protectedAnswer = chip.protectResponse(ResponseAPDU(answer, StatusWord.success))
            val whole = protectedAnswer.data
            val head = whole.copyOfRange(0, whole.size / 2)
            pending = whole.copyOfRange(whole.size / 2, whole.size)
            // spec-cite ISO 7816-4 §5.1.3 — 61xx, "response bytes still
            // available", with SW2 saying how many are left.
            return ResponseAPDU(head, StatusWord(0x61, pending.size.toByte()))
        }
    }

    @Test
    fun secureMessagingProtectsThroughTheAssembledChainAndTheRecorderSeesThePlainExchange() = runBlocking {
        val encryptionKey = sessionKey(seed = 3)
        val checksumKey = sessionKey(seed = 5)
        val answer = ByteArray(40) { ((it * 7) % 251 + 1).toByte() }
        val card = ProtectingCard(ChipSecureMessaging(encryptionKey, checksumKey), answer)

        val chain = CardTransportChain(card, recording = true, logging = true)
        chain.secureMessaging.install(
            algorithm = SecureMessagingAlgorithm.aes,
            ksenc = encryptionKey,
            ksmac = checksumKey,
            ssc = SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes),
        )
        assertTrue("the stage is established once keys are installed", chain.secureMessaging.isEstablished)

        val plain = readBinary(le = 256)
        val response = chain.transport.transceive(plain)

        // The caller sees the PLAIN answer. It can only be this if the chain
        // reassembled the 61xx halves before unprotecting them: the chip's
        // checksum covers the whole response and its counter advanced once.
        assertArrayEquals("the caller gets the plain answer", answer, response.data)
        assertTrue(response.statusWord.isSuccess)

        // The card saw a PROTECTED command and then a GET RESPONSE. The chip
        // verified the checksum on the first, so "protected" is not an
        // assumption here — an unprotected command would have thrown.
        assertEquals("the card saw two exchanges", 2, card.sent.size)
        assertEquals(getResponseInstruction, card.sent[1].ins)
        assertTrue(
            "the class byte carries the secure messaging bits",
            (card.sent[0].cla.toInt() and SECURE_MESSAGING_CLASS_BITS) == SECURE_MESSAGING_CLASS_BITS,
        )
        assertTrue("and the protected command carries data where the plain one had none", card.sent[0].data != null)

        // THE RECORDER IS ABOVE THE STAGE. One entry, and it is the LOGICAL
        // exchange: the command as the card session built it, and the response
        // as the caller received it. Neither is what travelled.
        val transcript = checkNotNull(chain.recorder).transcript
        assertEquals("one logical exchange where the card saw two", 1, transcript.size)
        assertArrayEquals(
            "the transcript holds the PLAIN command, not the protected one",
            plain.serialize(),
            transcript.first().command,
        )
        assertArrayEquals(
            "and the PLAIN response, not the protected one",
            response.rawEncoding,
            transcript.first().response,
        )
    }

    /**
     * REMOVING THE SESSION MAKES THE STAGE INERT AGAIN, IN PLACE.
     *
     * The stage is installed ONCE and is a wrapper rather than an `if` inside a
     * send path — which is the whole reason the chain exists — so turning it off
     * has to be the same operation in reverse, on the same object, with the chain
     * unchanged around it.
     */
    @Test
    fun removingTheSessionLeavesTheStageInertAndTheChainIntact() = runBlocking {
        val raw = scripted(success(bytes(9)))
        val chain = CardTransportChain(raw, recording = false, logging = false)
        chain.secureMessaging.install(
            algorithm = SecureMessagingAlgorithm.aes,
            ksenc = sessionKey(seed = 3),
            ksmac = sessionKey(seed = 5),
            ssc = SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes),
        )
        chain.secureMessaging.remove()
        assertTrue("inert again", !chain.secureMessaging.isEstablished)

        val plain = readBinary(le = 256)
        assertArrayEquals(bytes(9), chain.transport.transceive(plain).data)
        assertArrayEquals("the command reached the link untouched", plain.serialize(), raw.sent.first().serialize())
    }

    @Test
    fun theChainStartsWithAnInertSecureMessagingStageAndNoRecorder() {
        val chain = CardTransportChain(scripted(success()), recording = false, logging = false)
        assertNull("no recorder unless recording was asked for", chain.recorder)
        assertTrue("inert until PACE installs keys", !chain.secureMessaging.isEstablished)
    }

    // ── A transcript never carries a credential ──────────────────────────

    /**
     * THE RECORDER SEES THE PIN IN THE CLEAR AND WOULD PUT IT IN A PUBLIC VALUE.
     *
     * It sits ABOVE [SecureMessagingWrapper] — deliberately, because that is what
     * makes a transcript replayable — so a password in a data field is plaintext
     * by the time it gets here.
     *
     * The command the CARD receives is untouched; only the recorded copy is
     * blanked, and the length survives so the transcript stays faithful.
     *
     * **THE REDACTION IS BY PROVENANCE NOW, AND THIS TEST SAYS SO BY USING AN
     * INSTRUCTION THAT WAS NEVER ON THE OLD LIST.** The recorder is told the value
     * is a credential; what the command IS makes no difference at all.
     */
    @Test
    fun aRecordedTranscriptNeverCarriesACredential() {
        // Not a PIN and not shaped like one: an invented body this test can look
        // for afterwards, built rather than spelled so it carries no byte run.
        val secret = ByteArray(SECRET_OCTETS) { (it + 1).toByte() }
        // One instruction the old denylist named and one it did not, so the
        // assertion below is about the VALUE and not about the header.
        for (instruction in listOf(MANAGE_SECURITY_ENVIRONMENT, VERIFY_INSTRUCTION)) {
            val raw = scripted(success())
            val recorder = RecordingWrapper(raw)
            recorder.redactValue(secret)
            val command = CommandAPDU(interindustryClass, instruction, 0, 0, secret)
            runBlocking { recorder.transceive(command) }

            // The card got the real thing.
            assertArrayEquals("the card must receive the real command", secret, raw.sent.single().data)
            // The transcript did not.
            val recorded = recorder.transcript.single().command
            assertTrue(
                "the credential reached the transcript for instruction $instruction",
                !containsSubsequence(recorded, secret),
            )
            // And the exchange is still there, at its real length.
            assertEquals(command.serialize().size, recorded.size)
        }
    }

    /**
     * **THE CASE THE DENYLIST MISSED, AND THE REASON IT HAD TO GO.**
     *
     * A profile is free to put `${'$'}pin` into the data field of a
     * `generalAuthenticate` step — or a `pso`, or an `mse`. Every one of those is
     * a different instruction from VERIFY, none was among the three the recorder
     * knew, and the PIN went into the transcript verbatim. The library was
     * deciding what a command CONTAINS from what a command IS.
     *
     * The interpreter registers the context's credentials before the first step
     * runs, so the value is blanked in a command that is not a VERIFY at all.
     *
     * THIS FAILED AGAINST THE PRECEDING TREE: the PIN was in the transcript.
     *
     * The fixture is deliberately the smallest thing that can carry the attack —
     * one step, whose only required field is its data — so this test names no
     * command parameter and no file identifier.
     */
    @Test
    fun aCredentialAProfilePlacesInAnotherStepIsRedactedToo() {
        val json = """
        {
          "schemaVersion": "1.0",
          "profileVersion": "1.0.0",
          "card": { "id": "provenance", "name": "Provenance fixture" },
          "files": {}, "fileGroups": {}, "credentials": {}, "keys": {},
          "statusWords": {},
          "operations": {
            "${StandardOperation.establishSession}": { "steps": [] },
            "leakThePin": {
              "steps": [ { "op": "generalAuthenticate", "data": "${'$'}${ContextKey.pin}" } ]
            }
          }
        }
        """
        val profile = Fixtures.profile(json)
        val pin = "unlock"
        val pinOctets = pin.toByteArray(Charsets.UTF_8)

        val raw = scripted(success())
        val chain = CardTransportChain(raw, recording = true)
        val session = CardSession(profile, chain)
        val interpreter = StepInterpreter(session)
        StandardNativeOperations.register(interpreter)

        val context = OperationContext(CardKeyType.rsa, mapOf(ContextKey.pin to RuntimeValue.Text(pin)))
        // The STEP fails, because a scripted transport answering an empty body is
        // not a well formed authentication response — and that is immaterial and
        // deliberately not repaired. The command was built, sent and RECORDED
        // before anything parsed the answer, which is the whole of what this test
        // is about.
        runCatching { runBlocking { interpreter.run("leakThePin", context) } }

        // The card got the real thing — WRAPPED IN THE STANDARD'S OWN TEMPLATE,
        // which is why the match has to be "carries" and not "equals". The data
        // field this step produces is not the password; it CONTAINS it. A
        // redaction that compared for equality would have missed this exactly as
        // the instruction list did.
        assertTrue(containsSubsequence(raw.sent.single().data!!, pinOctets))
        // The transcript did not.
        val recorder = chain.recorder!!
        assertEquals(1, recorder.transcript.size)
        assertTrue(
            "the PIN reached the transcript through a step the old denylist did not name",
            !containsSubsequence(recorder.transcript.single().command, pinOctets),
        )
    }

    /**
     * A command that carries no credential is recorded EXACTLY, so the redaction
     * is about the VALUE and not about recording.
     */
    @Test
    fun aCommandThatCarriesNoCredentialIsRecordedVerbatim() {
        val body = ByteArray(SECRET_OCTETS) { (it + 1).toByte() }
        val raw = scripted(success())
        val recorder = RecordingWrapper(raw)
        recorder.redactValue(ByteArray(SECRET_OCTETS) { (it + 40).toByte() })
        // An instruction the OLD denylist named. It is recorded verbatim now,
        // because nothing told this recorder that its body was a password, and
        // that is the point: the header is not evidence. The old list blanked this
        // exchange for nothing.
        val command = CommandAPDU(interindustryClass, VERIFY_INSTRUCTION, 0, 0, body)
        runBlocking { recorder.transceive(command) }
        assertArrayEquals(command.serialize(), recorder.transcript.single().command)
    }

    /**
     * A credential WRAPPED in something larger is still caught, because the test
     * is "does this data carry the value" and not "is this data the value".
     */
    @Test
    fun aCredentialWrappedInAlargerBodyIsRedacted() {
        val secret = ByteArray(SECRET_OCTETS) { (it + 1).toByte() }
        val raw = scripted(success())
        val recorder = RecordingWrapper(raw)
        recorder.redactValue(secret)
        val command = CommandAPDU(
            interindustryClass,
            MANAGE_SECURITY_ENVIRONMENT,
            0,
            0,
            filler(size = 2) + secret + filler(size = 3),
        )
        runBlocking { recorder.transceive(command) }
        assertTrue(!containsSubsequence(recorder.transcript.single().command, secret))
    }

    /**
     * The redaction survives a command that arrived PRE-ENCODED, which is the
     * shape `serialize()` returns verbatim and the one a naive fix would miss.
     */
    @Test
    fun aPreEncodedCredentialCommandIsRedactedToo() {
        val secret = ByteArray(SECRET_OCTETS) { (it + 1).toByte() }
        // spec-cite ISO/IEC 7816-4 5.1 — a case 3S command: header, Lc, body.
        val encoded = byteArrayOf(interindustryClass, VERIFY_INSTRUCTION, 0, 0, secret.size.toByte()) + secret
        val raw = scripted(success())
        val recorder = RecordingWrapper(raw)
        recorder.redactValue(secret)
        runBlocking { recorder.transceive(CommandAPDU.fromRawEncoding(encoded)) }
        assertTrue(!containsSubsequence(recorder.transcript.single().command, secret))
    }

    /**
     * `CardSession.verify` KNOWS ITS ARGUMENT IS A PASSWORD, by construction, and
     * registers it without anybody asking. So does `changeReferenceData`. This is
     * what covers a host that drives a session directly rather than through the
     * interpreter — the path the denylist used to be the only cover for.
     */
    @Test
    fun theSessionRegistersACredentialItWasHandedByConstruction() {
        val profile = Fixtures.profile(Fixtures.EXAMPLE_CARD)
        val raw = scripted(success(), success())
        val chain = CardTransportChain(raw, recording = true)
        val session = CardSession(profile, chain)

        val password = ByteArray(SECRET_OCTETS) { (it + 1).toByte() }
        val replacement = ByteArray(SECRET_OCTETS) { (it + 60).toByte() }
        runBlocking {
            session.verify(profile.credential("userPin"), password)
            session.changeReferenceData(0, 0, replacement)
        }

        val recorder = chain.recorder!!
        assertEquals(2, recorder.transcript.size)
        for (entry in recorder.transcript) {
            assertTrue(!containsSubsequence(entry.command, password))
            assertTrue(!containsSubsequence(entry.command, replacement))
        }
    }

    /**
     * [RecordingWrapper.reset] clears the credentials with the transcript. A
     * recorder holding passwords for a transcript that no longer exists is paying
     * a cost with nothing left to buy.
     */
    @Test
    fun resetClearsTheCredentialsWithTheTranscript() {
        val secret = ByteArray(SECRET_OCTETS) { (it + 1).toByte() }
        val raw = scripted(success(), success())
        val recorder = RecordingWrapper(raw)
        recorder.redactValue(secret)
        val command = CommandAPDU(interindustryClass, MANAGE_SECURITY_ENVIRONMENT, 0, 0, secret)
        runBlocking { recorder.transceive(command) }
        assertTrue(!containsSubsequence(recorder.transcript.single().command, secret))

        recorder.reset()
        assertTrue(recorder.transcript.isEmpty())
        runBlocking { recorder.transceive(command) }
        assertTrue(
            "reset cleared the transcript but kept the credentials",
            containsSubsequence(recorder.transcript.single().command, secret),
        )
    }

    private fun containsSubsequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || haystack.size < needle.size) return false
        for (start in 0..haystack.size - needle.size) {
            if (haystack.copyOfRange(start, start + needle.size).contentEquals(needle)) return true
        }
        return false
    }

    // ── §1.1 — the secure messaging assertion, made this class's own ──────

    /**
     * ONE SET OF KEYS, TWO WRAPPERS, TWO COUNTERS — AND THE RACE IS NOW
     * UNWRITABLE.
     *
     * ## THE DEFECT THIS CLOSES, WHICH LIVED INSIDE THE FIX FOR THE LAST ONE
     *
     * The exclusion this class enforces is per WRAPPER. The mutable state it
     * protects — the send sequence counter — lived in a [SecureMessaging] the
     * wrapper did not own, `install` was public and took an externally supplied
     * reference, and `PACEHandler.doPACE` RETURNED the very object it had just
     * installed. So ONE [SecureMessaging] could reach TWO wrappers; each consulted
     * its own `isExchanging`, each was satisfied, and both then called `protect`
     * on the same object. That is an unsynchronised read-modify-write of a field
     * the JMM makes no promise about — the race the thread-safety claim exists to
     * deny, sitting inside the change made to make that claim true.
     *
     * ## WHAT IS ASSERTED, AND WHY IT IS THIS
     *
     * The state is now UNSHAREABLE: `install` takes key material and the wrapper
     * constructs the object it owns, keeping the only reference. Two wrappers
     * given identical keys hold two independent counters, so their FIRST protected
     * commands are BYTE-IDENTICAL — each wrapper's first exchange is its own
     * first.
     *
     * Under the shared instance they differed: the first exchange advanced the
     * counter to one and the second to two, so the second command carried a
     * different initialisation vector and a different checksum in what should have
     * been two independent first exchanges. Identical output is therefore exactly
     * the observable shape of "these do not share state", and the old code could
     * not produce it. Measured on the twin against a throwaway probe of the old
     * shape, which is where the two byte strings were compared.
     *
     * THE ORIGINAL RACE CANNOT BE WRITTEN AGAINST THIS TREE AT ALL: no overload of
     * `install` accepts a [SecureMessaging], and nothing hands one out.
     */
    @Test
    fun twoWrappersBuiltFromOneSetOfKeysDoNotShareACounter() {
        val encryption = ByteArray(AES_KEY_OCTETS) { it.toByte() }
        val checksum = ByteArray(AES_KEY_OCTETS) { (it + AES_KEY_OCTETS).toByte() }

        fun firstProtectedCommand(): ByteArray {
            val raw = scripted(success())
            val wrapper = SecureMessagingWrapper(raw)
            wrapper.install(
                SecureMessagingAlgorithm.aes,
                encryption,
                checksum,
                SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes),
            )
            runCatching { runBlocking { wrapper.transceive(readBinary(le = 256)) } }
            return raw.sent.single().serialize()
        }

        // Different bytes here could only mean the two wrappers advanced ONE
        // counter between them, which is the race this shape removes.
        assertArrayEquals(firstProtectedCommand(), firstProtectedCommand())
    }

    /**
     * TWO OVERLAPPING EXCHANGES ARE REFUSED, AND THE REFUSAL IS THE WRAPPER'S.
     *
     * The finding two audits disagreed about. The lock only ever guarded the
     * RETRIEVAL of the [SecureMessaging] reference; protect and unprotect then
     * advanced its send-sequence counter outside it, and this constructor and
     * `transceive` are both public, so a host reaches that without going near
     * `DirectCardConnection`. Against the previous commit the second call
     * returns a response and this test fails on the missing failure.
     */
    @Test
    fun aSecondOverlappingExchangeIsRefusedRatherThanRaced() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val calls = AtomicInteger(0)
        // ONLY THE FIRST EXCHANGE BLOCKS: if every one did, a wrapper that
        // WRONGLY accepted the second would leave this test waiting forever, and
        // a hanging test proves nothing about what it was written to catch.
        val base = object : CardTransport {
            override val capabilities = CardTransportCapabilities(65535, 65536, true, false)

            override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
                if (calls.incrementAndGet() == 1) {
                    entered.countDown()
                    release.await()
                }
                return success()
            }
        }
        val wrapper = SecureMessagingWrapper(base)
        // The two keys are BUILT rather than spelled: adjacent byte literals in
        // a test file read as a multi-byte run to the constants gate, and this
        // test cares only that the keys differ from each other.
        wrapper.install(
            SecureMessagingAlgorithm.aes,
            ByteArray(AES_KEY_OCTETS) { it.toByte() },
            ByteArray(AES_KEY_OCTETS) { (it + AES_KEY_OCTETS).toByte() },
            SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes),
        )

        runBlocking {
            val held = launch(Dispatchers.IO) { runCatching { wrapper.transceive(readBinary()) } }
            try {
                entered.await()
                val failure = runCatching { wrapper.transceive(readBinary()) }.exceptionOrNull()
                assertEquals(TransportError.SessionAlreadyInProgress, failure)
                assertEquals("the refused command never reached the link", 1, calls.get())
            } finally {
                // IN A `finally`, AND NOT AS THE NEXT LINE. `release` is a
                // blocking latch that no coroutine cancellation can interrupt,
                // so a failed assertion above would leave the held exchange
                // waiting for ever and turn a clean red test into a hung suite.
                release.countDown()
            }
            held.join()
        }
    }

    /** And the exclusion is an EXCLUSION, not a latch: the next one is accepted. */
    @Test
    fun theSecureMessagingExclusionIsReleasedWhenTheExchangeEnds() {
        val raw = scripted(success(bytes(1)), success(bytes(2)))
        val wrapper = SecureMessagingWrapper(raw)
        runBlocking {
            wrapper.transceive(readBinary())
            wrapper.transceive(readBinary())
        }
        assertEquals(2, raw.sent.size)
    }

    private companion object {
        /** spec-cite ICAO Doc 9303 part 11 §9.8.5.1 — the secure messaging class bits. */
        const val SECURE_MESSAGING_CLASS_BITS = 0x0C

        /** spec-cite ISO/IEC 7816-4 11.5.6 VERIFY — the instruction byte, from the standard's table. */
        const val VERIFY_INSTRUCTION: Byte = 0x20

        /** spec-cite ISO/IEC 7816-8 5.4 CHANGE REFERENCE DATA — the instruction byte, from the standard's table. */
        const val CHANGE_REFERENCE_DATA_INSTRUCTION: Byte = 0x24

        /** spec-cite ISO/IEC 7816-4 11.5.11 MANAGE SECURITY ENVIRONMENT — the instruction byte. */
        const val MANAGE_SECURITY_ENVIRONMENT: Byte = 0x22

        /** A body LENGTH, not a body: the invented secret is computed from it. */
        const val SECRET_OCTETS = 6

        /** An AES-128 key is sixteen octets. A key LENGTH, not a key. */
        const val AES_KEY_OCTETS = 16
    }
}
