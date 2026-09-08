/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.byte7Of
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.ccidMessage
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.levelOf
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.messageTypeOf
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.sequenceOf
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.slotOf
import io.github.steliyanh.eidkit.core.TransportError
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The CCID wire format, against an oracle written from the clause text.
 *
 * NOTHING HERE IS CHECKED AGAINST ITSELF. `FakeCCIDBulkLink.ccidMessage` lays
 * the ten-byte header out by hand from USB CCID 1.1 §4.1; `CCIDFrame.message`
 * builds it with shifts and a loop. A symmetric-agreement test is blind to a
 * shared defect, so the two are written differently on purpose and this file is
 * where they are made to agree.
 */
class CCIDFrameTest {

    private fun body(size: Int) = ByteArray(size) { it.toByte() }

    // ── The encoder against the hand-written oracle ───────────────────────

    @Test
    fun aMessageIsLaidOutAsTheClauseSaysItIs() {
        val payload = body(7)
        val built = CCIDFrame.message(
            messageType = CCIDFrame.PC_TO_RDR_XFR_BLOCK,
            slot = SOME_SLOT,
            sequence = SOME_SEQUENCE,
            specific = SOME_SPECIFIC,
            level = CCIDFrame.LEVEL_BEGINS_AND_CONTINUES,
            source = payload,
        )
        val expected = ccidMessage(
            type = CCIDFrame.PC_TO_RDR_XFR_BLOCK,
            sequence = SOME_SEQUENCE,
            slot = SOME_SLOT,
            byte7 = SOME_SPECIFIC,
            byte8 = CCIDFrame.LEVEL_BEGINS_AND_CONTINUES,
            byte9 = CCIDFrame.CHAIN_BEGINS_AND_ENDS,
            body = payload,
        )
        assertArrayEquals(expected, built)
    }

    @Test
    fun theLengthFieldIsFourBytesLeastSignificantFirst() {
        val payload = body(300)
        val built = CCIDFrame.message(CCIDFrame.PC_TO_RDR_XFR_BLOCK, 0, 0, 0, 0, payload)
        assertArrayEquals(ccidMessage(CCIDFrame.PC_TO_RDR_XFR_BLOCK, 0, body = payload), built)
        assertEquals(300L, CCIDFrame.declaredDataLength(built, built.size))
    }

    @Test
    fun theLevelParameterOccupiesTwoBytesLeastSignificantFirst() {
        val built = CCIDFrame.message(
            CCIDFrame.PC_TO_RDR_XFR_BLOCK,
            0,
            0,
            0,
            CCIDFrame.LEVEL_CONTINUE_RESPONSE,
        )
        assertEquals(CCIDFrame.LEVEL_CONTINUE_RESPONSE, built.levelOf())
    }

    @Test
    fun theHeaderFieldsSitWhereTheClausePutsThem() {
        val built = CCIDFrame.message(
            messageType = CCIDFrame.PC_TO_RDR_ICC_POWER_ON,
            slot = SOME_SLOT,
            sequence = SOME_SEQUENCE,
            specific = SOME_SPECIFIC,
            level = CCIDFrame.LEVEL_BEGINS_AND_ENDS,
        )
        assertEquals(CCIDFrame.PC_TO_RDR_ICC_POWER_ON, built.messageTypeOf())
        assertEquals(SOME_SLOT, built.slotOf())
        assertEquals(SOME_SEQUENCE, built.sequenceOf())
        assertEquals(SOME_SPECIFIC, built.byte7Of())
        assertEquals(CCIDFrame.HEADER_LENGTH, built.size)
    }

    /**
     * `ByteArray` IS MUTABLE WHERE SWIFT'S `[UInt8]` IS A VALUE TYPE. A caller
     * that reuses its buffer must not find the frame changing underneath it.
     */
    @Test
    fun theBodyIsCopiedIntoTheFrameAndNotAliased() {
        val source = body(5)
        val built = CCIDFrame.message(CCIDFrame.PC_TO_RDR_XFR_BLOCK, 0, 0, 0, 0, source)
        val before = built.copyOf()
        source.fill(-1)
        assertArrayEquals(before, built)
    }

    @Test
    fun aRangeThatDoesNotFitTheSourceIsRefused() {
        val source = body(4)
        for (range in listOf(-1 to 2, 0 to 9, 3 to 4)) {
            try {
                CCIDFrame.message(
                    CCIDFrame.PC_TO_RDR_XFR_BLOCK,
                    0,
                    0,
                    0,
                    0,
                    source,
                    offset = range.first,
                    length = range.second,
                )
                throw AssertionError("a range of $range was accepted")
            } catch (expected: IllegalArgumentException) {
                assertTrue(expected.message.orEmpty().isNotEmpty())
            }
        }
    }

    @Test
    fun onlyTheNamedRangeOfTheSourceIsSent() {
        val source = body(10)
        val built = CCIDFrame.message(CCIDFrame.PC_TO_RDR_XFR_BLOCK, 0, 0, 0, 0, source, offset = 4, length = 3)
        assertArrayEquals(source.copyOfRange(4, 7), built.copyOfRange(CCIDFrame.HEADER_LENGTH, built.size))
    }

    // ── Hostile lengths ──────────────────────────────────────────────────

    /**
     * dwLength IS UNSIGNED THIRTY-TWO BITS AND `Int` IS NOT. A reader declaring
     * four billion bytes must not come back as a negative number, because a
     * negative length reaching an allocation is the crash this guard exists for.
     */
    @Test
    fun aDeclaredLengthAboveTheSignedCeilingIsStillPositive() {
        val header = ccidMessage(
            type = CCIDFrame.RDR_TO_PC_DATA_BLOCK,
            sequence = 0,
            declaredLength = 0xFFFFFFFFL,
        )
        val declared = CCIDFrame.declaredDataLength(header, header.size)
        assertTrue("a declared length must never be negative, and this one was $declared", declared > 0)
        assertEquals(0xFFFFFFFFL, declared)
    }

    @Test
    fun aHeaderThatDidNotArriveIsATruncatedResponse() {
        val header = ccidMessage(type = CCIDFrame.RDR_TO_PC_DATA_BLOCK, sequence = 0)
        for (available in listOf(0, 1, CCIDFrame.HEADER_LENGTH - 1)) {
            val failure = failureOf { CCIDFrame.declaredDataLength(header, available) }
            assertEquals(available, (failure as TransportError.TruncatedResponse).byteCount)
        }
    }

    @Test
    fun aBodyThatDidNotArriveIsATruncatedResponse() {
        val message = ccidMessage(
            type = CCIDFrame.RDR_TO_PC_DATA_BLOCK,
            sequence = 0,
            body = body(6),
            declaredLength = 6,
        )
        val failure = failureOf { CCIDFrame.parse(message, message.size - 1) }
        assertTrue(failure is TransportError.TruncatedResponse)
    }

    @Test
    fun whatSitsPastTheDeclaredLengthIsNeverRead() {
        // The read buffer is longer than the message and holds whatever the last
        // exchange left in it. Only the declared body is a response.
        val payload = body(3)
        val message = ccidMessage(type = CCIDFrame.RDR_TO_PC_DATA_BLOCK, sequence = 0, body = payload)
        val buffer = message + body(20)
        val parsed = CCIDFrame.parse(buffer, message.size)
        assertArrayEquals(payload, parsed.data)
    }

    @Test
    fun aParsedBodyIsCopiedOutOfTheReadBuffer() {
        val message = ccidMessage(type = CCIDFrame.RDR_TO_PC_DATA_BLOCK, sequence = 0, body = body(4))
        val parsed = CCIDFrame.parse(message, message.size)
        val before = parsed.data
        message.fill(-1)
        assertArrayEquals("the read buffer reached into a parsed response", before, parsed.data)
        assertNotSame(parsed.data, parsed.data)
    }

    // ── The two status fields, which the predecessor conflated ────────────

    @Test
    fun theCardStatusIsTheLowTwoBits() {
        assertEquals(CCIDICCStatus.active, CCIDFrame.iccStatusOf(0))
        assertEquals(CCIDICCStatus.inactive, CCIDFrame.iccStatusOf(1))
        assertEquals(CCIDICCStatus.absent, CCIDFrame.iccStatusOf(2))
        assertEquals(CCIDICCStatus.reserved, CCIDFrame.iccStatusOf(3))
    }

    @Test
    fun theCommandStatusIsTheHighTwoBits() {
        assertEquals(CCIDCommandStatus.succeeded, CCIDFrame.commandStatusOf(0))
        assertEquals(CCIDCommandStatus.failed, CCIDFrame.commandStatusOf(SHIFTED_ONE))
        assertEquals(CCIDCommandStatus.timeExtensionRequested, CCIDFrame.commandStatusOf(SHIFTED_TWO))
        assertEquals(CCIDCommandStatus.reserved, CCIDFrame.commandStatusOf(SHIFTED_THREE))
    }

    /**
     * **THE PREDECESSOR'S DEFECT, PINNED SO IT CANNOT COME BACK.**
     *
     * `CCIDEIDDevice.validateResponse` masked bStatus with the HIGH two bits and
     * called the result a slot status. A failed command therefore read as an
     * inactive card, and a request for more time read as a missing one. The two
     * fields are independent and this asserts that reading either leaves the
     * other alone.
     */
    @Test
    fun theTwoStatusFieldsDoNotContaminateEachOther() {
        // A command that failed, on a card that is present and active.
        val failedButActive = SHIFTED_ONE
        assertEquals(CCIDCommandStatus.failed, CCIDFrame.commandStatusOf(failedButActive))
        assertEquals(CCIDICCStatus.active, CCIDFrame.iccStatusOf(failedButActive))

        // A command that succeeded, on a card that is present and not powered —
        // which is exactly what a power-off answers.
        val succeededButInactive = 1
        assertEquals(CCIDCommandStatus.succeeded, CCIDFrame.commandStatusOf(succeededButInactive))
        assertEquals(CCIDICCStatus.inactive, CCIDFrame.iccStatusOf(succeededButInactive))

        // More time wanted, and the card is still there.
        val waitingWithACard = SHIFTED_TWO
        assertEquals(CCIDCommandStatus.timeExtensionRequested, CCIDFrame.commandStatusOf(waitingWithACard))
        assertEquals(CCIDICCStatus.active, CCIDFrame.iccStatusOf(waitingWithACard))
    }

    private companion object {
        /**
         * Three header field values chosen for no reason at all: not a slot
         * anybody uses, not a sequence anybody starts at, and not a bBWI anybody
         * recommends. They exist so the encoder and the hand-written oracle can be
         * asked whether they put the same byte in the same place.
         */
        const val SOME_SLOT = 3

        /**
         * Deliberately not the first sequence number, so a builder that ignored
         * the argument and wrote zero would be caught.
         */
        const val SOME_SEQUENCE = 42

        /**
         * The type-specific byte at offset seven, which is bBWI on a transfer and
         * bPowerSelect on a power-on.
         */
        const val SOME_SPECIFIC = 9

        /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus is bits seven and six of bStatus. */
        const val SHIFTED_ONE = 1 shl 6

        const val SHIFTED_TWO = 2 shl 6

        const val SHIFTED_THREE = 3 shl 6
    }

    private fun failureOf(body: () -> Unit): Throwable = try {
        body()
        throw AssertionError("expected a failure and none was raised")
    } catch (failure: Throwable) {
        if (failure is AssertionError) throw failure
        failure
    }
}
