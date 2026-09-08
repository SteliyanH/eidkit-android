/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CommandAPDU
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.lang.reflect.Modifier
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

/**
 * `NFCCardTransport`, entirely above the seam.
 *
 * Every assertion here would have been impossible a wave ago: the class held an
 * `IsoDep` and no JVM test could construct one. What is NOT here is anything
 * about what Android does — the six-line device list on the transport says what
 * those questions are and why no fake can answer them.
 */
class NFCCardTransportTest {

    private companion object {
        /**
         * Lc sits after CLA, INS, P1 and P2.
         *
         * spec-cite ISO 7816-4 §5.1 — the command header is four bytes, generic
         * to every ISO 7816 card.
         */
        const val LC_OFFSET = 4

        /**
         * NO TEST IN THIS FILE CARES WHAT A HEADER SAYS, so all four header bytes
         * are this and none of them is a value. The transport never reads them;
         * they exist so a command can be built at all.
         */
        const val NEUTRAL: Byte = 0

        /** What a hostile link writes over a buffer it already handed back. */
        const val OVERWRITTEN: Byte = -1
    }

    /** A body whose every byte is its own offset, so nothing here is a constant. */
    private fun counting(size: Int) = ByteArray(size) { it.toByte() }

    private fun command(bodySize: Int = 0, le: Int? = null) = CommandAPDU(
        cla = NEUTRAL,
        ins = NEUTRAL,
        p1 = NEUTRAL,
        p2 = NEUTRAL,
        data = if (bodySize == 0) null else counting(bodySize),
        le = le,
    )

    // ── Capabilities ──────────────────────────────────────────────────────

    @Test
    fun capabilitiesComeFromTheLinkAndNotFromAGuess() {
        val link = FakeNFCLink(maxTransceiveLength = 512, isExtendedLengthApduSupported = true)
        val capabilities = NFCCardTransport(link).capabilities
        assertEquals(512, capabilities.maxCommandLength)
        assertEquals(512, capabilities.maxResponseLength)
        assertTrue(capabilities.supportsExtendedLength)
    }

    @Test
    fun aContactlessLinkIsAlwaysRemovable() {
        assertTrue(NFCCardTransport(FakeNFCLink()).capabilities.isRemovable)
    }

    /**
     * THE PLATFORM'S ANSWER IS REPORTED, NOT CORRECTED. A link may accept
     * extended-length framing while capping the exchange low; overriding it here
     * would be this library inventing a fact about hardware it cannot see, and
     * `ExtendedLengthAdapter` clamps against the length independently.
     */
    @Test
    fun extendedLengthIsReportedVerbatimEvenWhenItDisagreesWithTheLength() {
        val cramped = FakeNFCLink(maxTransceiveLength = 261, isExtendedLengthApduSupported = true)
        assertTrue(NFCCardTransport(cramped).capabilities.supportsExtendedLength)

        val roomy = FakeNFCLink(maxTransceiveLength = 65535, isExtendedLengthApduSupported = false)
        assertFalse(NFCCardTransport(roomy).capabilities.supportsExtendedLength)
    }

    /**
     * A maximum of zero is not a small link; it is a link reporting nothing.
     * Passing it upward would make `ExtendedLengthAdapter` refuse every command
     * with a body, turning a reporting failure into a total failure.
     */
    @Test
    fun aLinkThatReportsNoLengthGetsTheShortFormCeiling() {
        for (reported in listOf(0, -1, Int.MIN_VALUE)) {
            val capabilities = NFCCardTransport(FakeNFCLink(maxTransceiveLength = reported)).capabilities
            assertEquals(
                "a reported maximum of $reported must not reach the layers above",
                FakeNFCLink.SHORT_FORM_MAXIMUM_APDU,
                capabilities.maxCommandLength,
            )
        }
    }

    /** Nothing is floored otherwise: real handsets report values below the ceiling. */
    @Test
    fun aShortButPositiveMaximumIsNotFlooredUpward() {
        assertEquals(253, NFCCardTransport(FakeNFCLink(maxTransceiveLength = 253)).capabilities.maxCommandLength)
    }

    // ── Timeout ───────────────────────────────────────────────────────────

    @Test
    fun noTimeoutIsWrittenWhenNoneWasGiven() {
        val link = FakeNFCLink()
        NFCCardTransport(link)
        assertEquals(0, link.timeoutWrites)
        assertEquals(FakeNFCLink.UNSET_TIMEOUT, link.timeoutMillis)
    }

    @Test
    fun aGivenTimeoutIsWrittenExactlyOnce() {
        val link = FakeNFCLink()
        val transport = NFCCardTransport(link, timeoutMillis = 12000)
        assertEquals(1, link.timeoutWrites)
        assertEquals(12000, link.timeoutMillis)
        // Exchanges must not rewrite it: a host that lowered it after
        // construction would find the library putting it back.
        runBlocking { transport.transceive(command()) }
        assertEquals(1, link.timeoutWrites)
    }

    @Test
    fun aNonPositiveTimeoutIsRefusedAtConstruction() {
        for (bad in listOf(0, -1)) {
            try {
                NFCCardTransport(FakeNFCLink(), timeoutMillis = bad)
                throw AssertionError("a timeout of $bad was accepted")
            } catch (expected: IllegalArgumentException) {
                assertTrue(expected.message.orEmpty().contains("$bad"))
            }
        }
    }

    // ── The exchange ──────────────────────────────────────────────────────

    @Test
    fun theEncodedCommandIsWhatReachesTheLink() {
        val link = FakeNFCLink()
        val apdu = command(bodySize = 5, le = 7)
        runBlocking { NFCCardTransport(link).transceive(apdu) }
        assertEquals(1, link.received.size)
        assertArrayEquals(apdu.serialize(), link.received[0])
    }

    /**
     * A COMMAND THAT ARRIVED PRE-ENCODED REACHES THE LINK VERBATIM. Secure
     * messaging computes a checksum over exactly those bytes; re-deriving them
     * from the parsed fields would be a second encoder in the one place where the
     * bytes must not change.
     */
    @Test
    fun aPreEncodedCommandReachesTheLinkUnchanged() {
        // A well-formed ISO 7816-4 case 3S command: header, an Lc of seven,
        // and the seven body bytes it declares.
        val wire = ByteArray(12) { if (it == LC_OFFSET) 7 else it.toByte() }
        val link = FakeNFCLink()
        runBlocking { NFCCardTransport(link).transceive(CommandAPDU.fromRawEncoding(wire)) }
        assertArrayEquals(wire, link.received[0])
    }

    @Test
    fun theCardsAnswerBecomesABodyAndAStatusWord() {
        // The answer counts up from zero, so the two status bytes are named by
        // POSITION rather than by value and this test states no constant at all.
        val answer = counting(8)
        val split = answer.size - 2
        val link = FakeNFCLink(answer = { answer })
        val response = runBlocking { NFCCardTransport(link).transceive(command()) }
        assertArrayEquals(answer.copyOfRange(0, split), response.data)
        assertEquals(answer[split], response.sw1)
        assertEquals(answer[split + 1], response.sw2)
    }

    /** Legal, and the answer to every ISO 7816-4 case 1 and case 3 command. */
    @Test
    fun anAnswerThatIsNothingButAStatusWordIsLegal() {
        val link = FakeNFCLink(answer = { ByteArray(2) })
        val response = runBlocking { NFCCardTransport(link).transceive(command()) }
        assertEquals(0, response.data.size)
    }

    // ── Refusals ──────────────────────────────────────────────────────────

    @Test
    fun aCommandLongerThanTheLinkCarriesIsRefusedBeforeItIsSent() {
        val link = FakeNFCLink(maxTransceiveLength = 40)
        val apdu = command(bodySize = 64)
        val failure = failureOf { NFCCardTransport(link).transceive(apdu) }
        val tooLong = failure as TransportError.CommandTooLong
        assertEquals(apdu.serialize().size, tooLong.length)
        assertEquals(40, tooLong.maximum)
        assertTrue("the command must not have reached the link", link.received.isEmpty())
    }

    @Test
    fun aLinkThatIsNotConnectedIsReportedBeforeAnythingIsSent() {
        val link = FakeNFCLink(isConnected = false)
        assertSame(TransportError.NotConnected, failureOf { NFCCardTransport(link).transceive(command()) })
        assertTrue(link.received.isEmpty())
    }

    @Test
    fun ananswerTooShortToCarryAStatusWordIsTyped() {
        val link = FakeNFCLink(answer = { ByteArray(1) })
        val failure = failureOf { NFCCardTransport(link).transceive(command()) }
        assertEquals(1, (failure as TransportError.TruncatedResponse).byteCount)
    }

    /**
     * docs/API-NAMES.md §3.1: widening a `TransportError` into
     * `CardError.Transport` is legal and changes the value a caller catches,
     * which is a migration rather than a refactor. The twin has this test.
     */
    @Test
    fun aTransportErrorFromTheLinkReachesTheCallerUnchanged() {
        val link = FakeNFCLink(answer = { throw TransportError.ConnectionLost })
        assertSame(TransportError.ConnectionLost, failureOf { NFCCardTransport(link).transceive(command()) })
    }

    /** The net. Nothing untyped escapes, whatever the seam did. */
    @Test
    fun anyOtherFailureFromTheLinkBecomesACommunicationFailure() {
        val raised = listOf(
            IOException("the reader gave up"),
            RuntimeException("a platform class this library has never heard of"),
            IllegalArgumentException("nor this one"),
        )
        for (failure in raised) {
            val link = FakeNFCLink(answer = { throw failure })
            assertSame(
                "${failure.javaClass.simpleName} escaped untyped",
                TransportError.CommunicationFailed,
                failureOf { NFCCardTransport(link).transceive(command()) },
            )
        }
    }

    /**
     * Cancellation is not a link failure. Converting it would leave a cancelled
     * coroutine running to completion, which is the bug that looks like a leak.
     */
    @Test
    fun cancellationIsNotConvertedIntoALinkFailure() {
        val link = FakeNFCLink(answer = { throw CancellationException("the host backed out") })
        val failure = failureOf { NFCCardTransport(link).transceive(command()) }
        assertTrue(failure is CancellationException)
    }

    // ── ByteArray is mutable where Swift's [UInt8] is not ─────────────────

    /**
     * `ByteArray` IS THE DIFFERENCE THIS PLATFORM PAYS FOR (docs/API-NAMES.md
     * §1.1). Swift's `[UInt8]` copies itself; a `ByteArray` does not, and Kotlin
     * will not stop a link from keeping the buffer it handed back and writing
     * into it afterwards.
     */
    @Test
    fun byteArraysAreCopiedInAndOutAtTheSeam() {
        val shared = counting(8)
        val link = FakeNFCLink(answer = { shared })
        val response = runBlocking { NFCCardTransport(link).transceive(command()) }
        val before = response.data
        shared.fill(OVERWRITTEN)
        assertArrayEquals("the link overwrote a response a caller was holding", before, response.data)
        assertNotSame(shared, response.data)
    }

    @Test
    fun theArrayHandedToTheLinkIsNotOneTheCallerStillOwns() {
        val wire = ByteArray(9) { if (it == LC_OFFSET) 4 else it.toByte() }
        val apdu = CommandAPDU.fromRawEncoding(wire)
        val link = FakeNFCLink()
        runBlocking { NFCCardTransport(link).transceive(apdu) }
        // The link may write into what it was given; the command must not change.
        link.received[0].fill(OVERWRITTEN)
        assertArrayEquals(wire, apdu.serialize())
        assertNotSame(wire, link.received[0])
    }

    // ── §1.1, claim 1 of the assertion this class carries ─────────────────

    /**
     * Claim 1 of the three the `@unchecked`-equivalent assertion rests on: this
     * class adds NO UNGUARDED MUTABLE STATE. Stated in the KDoc, and asserted
     * here rather than trusted, because a `var` added later would silently make
     * the argument false.
     *
     * THE CLAIM USED TO BE "NO MUTABLE STATE AT ALL" AND THIS TEST ENFORCED IT
     * EXACTLY, which is why the exclusion that makes claim 3 true had to come
     * through here and say what it is. There is one `var` and its name is
     * pinned: any OTHER one still fails, which is the whole value of the test.
     */
    @Test
    fun theTransportAddsNoUnguardedMutableState() {
        val mutable = NFCCardTransport::class.java.declaredFields
            .filterNot { it.isSynthetic }
            .filterNot { Modifier.isStatic(it.modifiers) }
            .filterNot { Modifier.isFinal(it.modifiers) }
            .map { it.name }
        assertEquals(
            "NFCCardTransport grew a mutable field beyond the guarded exchange flag",
            listOf("isExchanging"),
            mutable,
        )
        val guard = NFCCardTransport::class.java.declaredFields.single { it.name == "exchangeLock" }
        assertTrue("the exchange flag's lock must itself be final", Modifier.isFinal(guard.modifiers))
    }

    // ── §1.1, claim 3 — and it is this class's property now ───────────────

    /**
     * TWO OVERLAPPING EXCHANGES ARE REFUSED, AND THE REFUSAL IS THIS CLASS'S.
     *
     * Claim 3 used to read "at most one exchange is in flight, because
     * `DirectCardConnection` refuses overlap" — true, and a property of a type
     * a host is under no obligation to use. This constructor and `transceive`
     * are both public. Against the previous commit the second call reaches the
     * link and returns a response, and this test fails on the missing failure.
     */
    @Test
    fun aSecondOverlappingExchangeIsRefused() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val calls = AtomicInteger(0)
        // ONLY THE FIRST EXCHANGE BLOCKS. If every one did, a transport that
        // WRONGLY accepted the second would leave this test waiting forever, and
        // a hanging test proves nothing about what it was written to catch.
        val link = FakeNFCLink(answer = { command ->
            if (calls.incrementAndGet() == 1) {
                entered.countDown()
                release.await()
            }
            FakeNFCLink.echoOf(command)
        })
        val transport = NFCCardTransport(link)

        runBlocking {
            val held = launch(Dispatchers.IO) { runCatching { transport.transceive(command()) } }
            try {
                entered.await()
                val failure = runCatching { transport.transceive(command()) }.exceptionOrNull()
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
    fun theExclusionIsReleasedWhenTheExchangeEnds() {
        val link = FakeNFCLink()
        val transport = NFCCardTransport(link)
        runBlocking {
            transport.transceive(command())
            transport.transceive(command())
        }
        assertEquals(2, link.received.size)
    }

    private fun failureOf(body: suspend () -> Unit): Throwable = try {
        runBlocking { body() }
        throw AssertionError("expected a failure and none was raised")
    } catch (failure: Throwable) {
        if (failure is AssertionError) throw failure
        failure
    }
}
