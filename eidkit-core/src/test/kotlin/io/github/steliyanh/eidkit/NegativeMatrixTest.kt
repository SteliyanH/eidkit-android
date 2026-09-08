/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.profile.StatusWordMapping
import io.github.steliyanh.eidkit.profile.StatusWordPattern
import io.github.steliyanh.eidkit.profile.StatusWordTable
import io.github.steliyanh.eidkit.session.CardSession
import io.github.steliyanh.eidkit.session.ChunkedReadPolicy
import io.github.steliyanh.eidkit.transport.CardTransportChain
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import io.github.steliyanh.eidkit.transport.wrappers.GetResponseWrapper
import io.github.steliyanh.eidkit.transport.wrappers.WrongLengthRetryWrapper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * TR-03105 Part 3.1 mines the failure shapes a hostile or simply broken card can
 * present at the ISO 7816-4 transport boundary. The happy path is covered
 * elsewhere; every test here is about what happens when the card does NOT
 * cooperate, and every assertion is against a TYPED error — never a string, and
 * nothing here may hang, crash or index past the end of a buffer.
 *
 * FOUR OF THESE ARE REGRESSION TESTS FOR DEFECTS THE TWIN SHIPPED and a review
 * caught. Each is written so that it FAILS against the wrong behaviour rather
 * than merely passing against the right one.
 */
class NegativeMatrixTest {

    // spec-cite ISO 7816-4 §5.1.1 and §7.2.3 — the interindustry class byte and
    // READ BINARY. Published, generic, and the only command bytes this file has.
    private val interindustryClass: Byte = 0x00
    private val readBinaryInstruction: Byte = 0xB0.toByte()
    private val selectInstruction: Byte = 0xA4.toByte()

    private fun readBinary(le: Int? = null) = CommandAPDU(interindustryClass, readBinaryInstruction, 0, 0, le = le)

    private fun scripted(vararg responses: ResponseAPDU) =
        ScriptedCardTransport(responses.map { ScriptedCardTransport.Exchange(it) })

    // ── 61xx: THE CHAIN IS BOUNDED ───────────────────────────────────────

    /**
     * A CARD THAT ANSWERS "MORE DATA AVAILABLE" FOREVER MUST NOT HANG THE READ.
     *
     * The wrapper stops on its own: no cancellation, no session timeout, no help
     * from the caller. The twin shipped this loop UNBOUNDED and a review caught
     * it — and this platform is the one where it actually matters, because a
     * contactless session's own timeout is a property of one platform and a USB
     * CCID reader has none.
     *
     * IT FAILS AGAINST THE WRONG BEHAVIOUR: the transport below answers 61xx to
     * everything, forever, so an unbounded implementation never returns and this
     * test hangs rather than passes.
     */
    @Test
    fun aChainThatNeverTerminatesIsAbandonedAtTheBound() = runBlocking {
        // spec-cite ISO 7816-4 §5.1.3 — 61xx, more response bytes available.
        val hostile = ConstantCardTransport({ ResponseAPDU(bytes(0xFF), StatusWord(0x6101)) })
        try {
            GetResponseWrapper(hostile, maxExchanges = 8).transceive(readBinary())
            fail("expected the wrapper to abandon the chain")
        } catch (expected: TransportError.GetResponseChainTooLong) {
            assertEquals(8, expected.exchanges)
        }
        // Exactly the bound, and not one exchange more: the original command
        // plus eight GET RESPONSEs, and the ninth never happens.
        assertEquals(9, hostile.exchangeCount)
    }

    /** The bound is per instance, so a host with a slower card can raise it. */
    @Test
    fun theBoundIsOverridablePerInstance() = runBlocking {
        // spec-cite ISO 7816-4 §5.1.3 — 61xx, more response bytes available.
        val hostile = ConstantCardTransport({ ResponseAPDU(bytes(0xFF), StatusWord(0x6101)) })
        try {
            GetResponseWrapper(hostile, maxExchanges = 2).transceive(readBinary())
            fail("expected the chain to be abandoned")
        } catch (expected: TransportError.GetResponseChainTooLong) {
            assertEquals(2, expected.exchanges)
        }
        assertEquals(3, hostile.exchangeCount)
    }

    /**
     * The default must sit beyond any legitimate card. An extended-length
     * response caps at 65,536 bytes, which even 256-byte chunks reach in 256
     * exchanges, so a smaller default would cut a legitimate long read short.
     */
    @Test
    fun theDefaultBoundIsBeyondAnyLegitimateCard() {
        assertTrue(GetResponseWrapper.defaultMaxExchanges >= 256)
        assertEquals(GetResponseWrapper.defaultMaxExchanges, GetResponseWrapper(scripted()).maxExchanges)
    }

    // ── 6Cxx: THE RETRY IS SINGLE-SHOT ───────────────────────────────────

    /**
     * ISO 7816-4 §5.3.4 prescribes exactly ONE retry with the corrected length.
     *
     * A card that answers 6Cxx to the RETRY as well must SURFACE, to be mapped
     * by the status word table, rather than drive a second retry. The card here
     * answers a different 6Cxx each time, so a looping implementation would
     * renegotiate forever; this test fails — by hanging, or by seeing a third
     * exchange — against anything but single-shot.
     */
    @Test
    fun theRetryHappensExactlyOnce() = runBlocking {
        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, wrong Le, retry with this one.
        val raw = scripted(statusOnly(0x6C08), statusOnly(0x6C10))
        val response = WrongLengthRetryWrapper(raw).transceive(readBinary(le = 0xFF))

        assertEquals("the second 6C reaches the caller", 0x6C10, response.statusWord.value)
        assertEquals("no third exchange may be issued", 2, raw.sent.size)
        assertEquals("the one retry used the length the card asked for", 0x08, raw.sent[1].le)
    }

    /**
     * A COMMAND WITH NO Le CANNOT BE CORRECTED, so it is passed straight
     * through. "Resend with the length the card asked for" has nothing to act
     * on, and inventing one would send the card a command of a different ISO
     * case than the caller wrote.
     */
    @Test
    fun aCommandWithNoExpectedLengthIsNotRetried() = runBlocking {
        // spec-cite ISO 7816-4 §5.3.4 — 6Cxx, wrong Le, retry with this one.
        val raw = scripted(statusOnly(0x6C20))
        val command = CommandAPDU(interindustryClass, selectInstruction, 0x08, 0x00, data = bytes(1, 2), le = null)
        val response = WrongLengthRetryWrapper(raw).transceive(command)

        assertEquals(0x6C20, response.statusWord.value)
        assertEquals("nothing to correct means nothing to resend", 1, raw.sent.size)
    }

    // ── STATUS WORD PRECEDENCE ───────────────────────────────────────────

    /**
     * STEP-LOCAL BEATS PROFILE, WHICH BEATS ISO — AND A STEP-LOCAL TABLE MUST
     * NOT SILENTLY ADOPT THE ISO DEFAULTS.
     *
     * The twin built its step-local table through an initialiser that always
     * merged the ISO defaults in. That inverted the precedence: a step that
     * overrode ONE status word then answered for every OTHER status word too,
     * out of the generic ISO meanings, so the PROFILE's table — which is
     * supposed to outrank ISO — was never reached for any of them.
     *
     * THIS TEST FAILS AGAINST THAT BEHAVIOUR. The step-local table below
     // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
     * mentions only an unrelated pattern; the profile gives 6A82 a meaning of
     * its own; the ISO defaults give 6A82 the generic one. A step-local table
     * that had merged ISO in would answer `FileNotFound` here, and the assertion
     * demands the profile's name instead.
     */
    @Test
    fun aStepLocalOverrideDoesNotShadowTheProfileTableForOtherStatusWords() {
        // spec-cite ISO 7816-4 §5.1.3, table 6 — 6A82, file not found. The
        // generic meaning the standard assigns, which the profile overrides.
        val overridden = StatusWord(0x6A82)

        val profileTable = table(pattern("6A82") to custom("EXAMPLE_SLOT_EMPTY"))
        val stepOverrides = listOf(pattern("6F00") to custom("UNRELATED"))

        // The precedence, resolved the way `CardSession.transmit` resolves it.
        val resolved = resolve(stepOverrides, profileTable, overridden)
        assertTrue("the profile's meaning must win over the ISO default", resolved is CardError.ProfileDefined)
        assertEquals("EXAMPLE_SLOT_EMPTY", (resolved as CardError.ProfileDefined).name)

        // …and the step's OWN override still wins where it applies.
        // spec-cite ISO 7816-4 §5.1.3 — 6Fxx, no precise diagnosis.
        val stepOwn = resolve(stepOverrides, profileTable, StatusWord(0x6F00))
        assertEquals("UNRELATED", (stepOwn as CardError.ProfileDefined).name)
    }

    /**
     * THE MECHANISM THE TEST ABOVE RESTS ON, ASSERTED DIRECTLY.
     *
     * A step-local table built WITHOUT the ISO defaults answers "I do not know
     * this one" for a status word the step did not mention, which is what lets
     * the profile's table have its say. Built WITH them it answers the generic
     * ISO meaning instead — and the fall-through never happens. That one
     * argument is the difference between the two behaviours, and this is the
     * assertion that fails if it is ignored.
     */
    @Test
    fun aStepLocalTableMustNotMergeTheISODefaults() {
        // spec-cite ISO 7816-4 §5.1.3 — 6Fxx, no precise diagnosis.
        val overrides = listOf(pattern("6F00") to custom("UNRELATED"))
        val unmentioned = StatusWord(0x6A82)

        val correct = StatusWordTable(overrides, includeISODefaults = false)
        assertTrue(
            "a step-local table must not answer for what the step did not mention",
            correct.error(unmentioned) is CardError.UnexpectedStatusWord,
        )

        val defective = StatusWordTable(overrides, includeISODefaults = true)
        assertEquals(
            "and this is what it would answer if it did — pre-empting the profile",
            CardError.FileNotFound,
            defective.error(unmentioned),
        )
    }

    /**
     * `CardSession.transmit`'s precedence rule, written out so a test can hold
     * it: step-local first, and only if the step said nothing does the profile's
     * table — and behind it the ISO defaults it was built with — get a say.
     */
    private fun resolve(
        overrides: List<Pair<StatusWordPattern, StatusWordMapping>>,
        profileTable: StatusWordTable,
        statusWord: StatusWord,
    ): CardError? {
        if (overrides.isNotEmpty()) {
            val stepLocal = StatusWordTable(overrides, includeISODefaults = false).error(statusWord)
            if (stepLocal != null && stepLocal !is CardError.UnexpectedStatusWord) {
                return stepLocal
            }
        }
        return profileTable.error(statusWord)
    }

    /**
     * The other half of the same property: a table built WITH the ISO defaults
     * still lets a profile entry override one of them, and leaves the rest.
     */
    @Test
    fun aProfileEntryOverridesOneISODefaultAndNotTheOthers() {
        // spec-cite ISO 7816-4 §5.1.3, table 6 — a generic interindustry status word.
        val table = table(pattern("6A82") to custom("EXAMPLE_SLOT_EMPTY"))
        assertTrue(table.error(StatusWord(0x6A82)) is CardError.ProfileDefined)
        // spec-cite ISO 7816-4 §5.1.3, table 6 — 6983 and 6985, still generic.
        assertEquals(CardError.AuthenticationMethodBlocked, table.error(StatusWord(0x6983)))
        assertEquals(CardError.ConditionsOfUseNotSatisfied, table.error(StatusWord(0x6985)))
    }

    // ── Unmapped and malformed ───────────────────────────────────────────

    @Test
    fun anUnmappedStatusWordSurfacesAsItselfAndNeverAsProse() {
        // spec-cite ISO 7816-4 §5.1.3 — 6Fxx, no precise diagnosis.
        // Not "unknown", not a sentence: the two bytes, in a typed error, for
        // the caller to decide about.
        val unmapped = StatusWord(0x6F00)
        val resolved = table().error(unmapped)
        assertTrue(resolved is CardError.UnexpectedStatusWord)
        assertEquals(unmapped, (resolved as CardError.UnexpectedStatusWord).statusWord)
    }

    @Test
    fun aTruncatedResponseIsATypedErrorRatherThanAnIndexPastTheEnd() {
        try {
            ResponseAPDU.fromRawEncoding(bytes(0x61))
            fail("one byte cannot carry a status word")
        } catch (expected: TransportError.TruncatedResponse) {
            assertEquals(1, expected.byteCount)
        }
    }

    // ── A card that goes silent mid-read ─────────────────────────────────

    /**
     * THE CARD LEAVES THE FIELD MID-CHAIN. The 61xx wrapper must surface the
     * transport's own typed error UNCHANGED — not swallow it, not rewrap it as
     * a chain failure, and not return the bytes it had already collected as if
     * the read had finished.
     */
    @Test
    fun aCardGoingSilentMidChainSurfacesTheTransportsOwnError() = runBlocking {
        // spec-cite ISO 7816-4 §5.1.3 — 61xx, more response bytes available.
        val raw = ScriptedCardTransport(
            listOf(
                ScriptedCardTransport.Exchange(ResponseAPDU(bytes(1, 2), StatusWord(0x6104))),
                ScriptedCardTransport.Exchange.failing(TransportError.ConnectionLost),
            ),
        )
        try {
            GetResponseWrapper(raw).transceive(readBinary())
            fail("a partial read must not be reported as a complete one")
        } catch (expected: TransportError) {
            assertTrue("the link's own error, unchanged", expected is TransportError.ConnectionLost)
        }
    }

    /**
     * THE SCRIPT RUNS OUT — the stand-in for a card that stops answering
     * altogether. The chain must end with a typed error rather than spinning.
     */
    @Test
    fun aChainAgainstACardThatStopsAnsweringEndsTyped() = runBlocking {
        // spec-cite ISO 7816-4 §5.1.3 — 61xx, more response bytes available.
        val raw = scripted(ResponseAPDU(bytes(1), StatusWord(0x6108)))
        try {
            GetResponseWrapper(raw).transceive(readBinary())
            fail("expected the exhausted link to surface")
        } catch (expected: TransportError) {
            assertTrue(expected is TransportError.NotConnected)
        }
        assertTrue(raw.isScriptExhausted)
    }

    // ── Chunked reads: the degradation path ──────────────────────────────

    /**
     * THE POLICY DEGRADES ONCE, THEN REFUSES.
     *
     * Architecture §2.4 row 2: iOS had a fallback and Android had none, so
     * Android failed outright on a device with a small `maxTransceiveLength`
     * where iOS degraded. Both platforms have it now, and it is proved to MOVE
     * rather than merely to exist.
     */
    @Test
    fun theChunkedReadPolicyDegradesExactlyOnceThenRefuses() {
        val initial = ChunkedReadPolicy()
        val degraded = initial.degrade()
        assertNotNull("there must be a rung to step down to", degraded)
        assertTrue(
            "degrading must actually reduce the chunk size",
            degraded!!.chunkSize < initial.chunkSize,
        )
        assertEquals(ChunkedReadPolicy.defaultDegradedChunkSize, degraded.chunkSize)
        assertNull("nowhere further to back off to", degraded.degrade())
    }

    /**
     * AND THE SESSION'S KNOB ACTUALLY MOVES IT. `reduceReadChunkSize` returns
     * true once and false afterwards, which is what tells a caller that a
     * shrinking retry is worth attempting — and, the second time, that it is
     * not.
     */
    @Test
    fun reducingTheChunkSizeSucceedsOnceAndThenReportsThatItCannot() {
        val session = session()
        assertTrue("the first reduction must succeed", session.reduceReadChunkSize())
        assertTrue("the second must report that there is nowhere left", !session.reduceReadChunkSize())
    }

    /**
     * A HOST-SUPPLIED CHUNK SIZE STILL DEGRADES, AND STILL STOPS.
     *
     * The sizes are taken from the policy's own published defaults rather than
     * written as numbers: they are link throughput figures, not card data, and
     * the test is about the RELATION between the two rungs, not their values.
     */
    @Test
    fun aHostSuppliedChunkSizeStillDegradesToItsFloor() {
        val floor = ChunkedReadPolicy.defaultDegradedChunkSize
        val ceiling = ChunkedReadPolicy.defaultChunkSize

        val policy = ChunkedReadPolicy(chunkSize = ceiling, degradedChunkSize = floor)
        assertEquals(floor, policy.degrade()!!.chunkSize)

        // A policy already at its floor has nowhere left to go, and one BELOW
        // its floor must not step back UP to it.
        assertNull(ChunkedReadPolicy(chunkSize = floor, degradedChunkSize = floor).degrade())
        assertNull(ChunkedReadPolicy(chunkSize = floor - 1, degradedChunkSize = floor).degrade())
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private fun session() = CardSession(
        Fixtures.profile(Fixtures.EXAMPLE_CARD),
        CardTransportChain(scripted(), recording = false, logging = false),
    )

    private fun pattern(text: String) = requireNotNull(StatusWordPattern.parse(text))

    private fun custom(name: String) = StatusWordMapping.Custom(name)

    private fun table(vararg entries: Pair<StatusWordPattern, StatusWordMapping>) = StatusWordTable(entries.toList())
}
