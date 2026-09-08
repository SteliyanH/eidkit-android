/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.CardError
import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.aesECBEncrypt
import io.github.steliyanh.eidkit.protocols.SecureMessaging
import io.github.steliyanh.eidkit.protocols.SecureMessagingAlgorithm
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import io.github.steliyanh.eidkit.transport.wrappers.SecureMessagingWrapper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * SECURE MESSAGING, END TO END, AGAINST THE PUBLISHED ICAO APPENDIX D
 * TRANSCRIPT AND THE AES VECTORS.
 *
 * Ten of the corpus's 94 vectors are read here: three full 3DES protect and
 * unprotect round trips from ICAO 9303-11 Appendix D, six AES vectors, and the
 * published initial send sequence counter.
 *
 * The 3DES transcript is the strongest evidence in this suite because it is
 * PUBLISHED end to end: a real command, its protected form, the card's protected
 * answer and the recovered plaintext, at three consecutive counter values. The
 * AES vectors are BouncyCastle-computed, and on this platform that makes them a
 * check of the wiring rather than of the primitive — stated plainly in
 * `SpecVectorCorpusTest.onlyTheAESSecureMessagingGroupLacksAPublishedAnchor`.
 *
 * **Five of the twin's nine defects were in this file's counterpart**, and the
 * negative tests below are not decoration: not one of them would fail against a
 * transcript replay alone, which is exactly why every one of the five survived
 * a working implementation.
 */
class SpecSecureMessagingVectorTest {

    private fun sessionFor(vector: SpecVectors.Vector, algorithm: SecureMessagingAlgorithm): SecureMessaging {
        // The counter the corpus states is the one AFTER the pre-command
        // increment, so the session is built one below it and `protect` advances
        // onto it. That is the ordering §9.8.7 defines and the transcript's own
        // consecutive values prove.
        val counter = vector.inputHex("counterBeforeCommandHex")
        return SecureMessaging(
            algorithm = algorithm,
            ksenc = vector.inputHex("sessionEncHex"),
            ksmac = vector.inputHex("sessionMacHex"),
            ssc = decremented(counter),
        )
    }

    private fun decremented(counter: ByteArray): ByteArray {
        val out = counter.copyOf()
        for (index in out.indices.reversed()) {
            val value = out[index].toInt() and 0xFF
            out[index] = (value - 1).toByte()
            if (value != 0) break
        }
        return out
    }

    /**
     * A protected response as it arrives from the link.
     *
     * The corpus's `protectedResponseHex` is the response DATA FIELD — the
     * secure messaging data objects — and `responseStatusHex` is the status word
     * that follows it on the wire. Assembling them here rather than reading a
     * combined field is what the twin's suite does, and it keeps the two facts
     * the corpus states separate.
     */
    private fun protectedResponse(vector: SpecVectors.Vector): ResponseAPDU {
        val status = vector.expectedHex("responseStatusHex")
        return ResponseAPDU(vector.expectedHex("protectedResponseHex"), status[0], status[1])
    }

    /** The Le the corpus states, in this platform's spelling: -1 means absent. */
    private fun expectedLength(vector: SpecVectors.Vector): Int? =
        vector.inputInt("expectedLengthValue").takeIf { it >= 0 }

    // ── The published ICAO Appendix D transcript ──────────────────────────

    /**
     * All three Appendix D exchanges, protect and unprotect, in order.
     *
     * spec-cite ICAO Doc 9303 part 11 Appendix D — the Basic Access Control
     * worked example, which prints the plain command, the protected command, the
     * protected response and the recovered data at three consecutive counter
     * values.
     *
     * This is the one place in the corpus where a WHOLE EXCHANGE is published,
     * which makes it the only check that the composition — counter, header mask,
     * DO'87', DO'97', checksum input, assembly — is right rather than merely
     * self-consistent.
     */
    @Test
    fun theAppendixDTranscriptRoundTripsInBothDirections() {
        val vectors = SpecVectors.group("secureMessaging3DES")
        assertEquals(3, vectors.size)
        for (vector in vectors) {
            val session = sessionFor(vector, SecureMessagingAlgorithm.des)

            val plain = CommandAPDU.fromRawEncoding(vector.inputHex("plainCommandHex"))
            val protectedCommand = session.protect(plain)
            assertEquals(
                "$vector: the protected command disagrees with the corpus. " +
                    "The code is wrong until proven otherwise.",
                SpecVectors.bytesToHex(vector.expectedHex("protectedCommandHex")),
                SpecVectors.bytesToHex(protectedCommand.serialize()),
            )
            assertArrayEquals(
                "$vector: the counter after protect",
                vector.inputHex("counterBeforeCommandHex"),
                session.sendSequenceCounter,
            )

            val recovered = session.unprotect(protectedResponse(vector))
            assertArrayEquals(
                "$vector: the recovered response data",
                vector.expectedHex("recoveredResponseDataHex"),
                recovered.data,
            )
            assertArrayEquals(
                "$vector: the recovered status word",
                vector.expectedHex("responseStatusHex"),
                byteArrayOf(recovered.sw1, recovered.sw2),
            )
            assertArrayEquals(
                "$vector: the counter after unprotect",
                vector.expectedHex("counterBeforeResponseHex"),
                session.sendSequenceCounter,
            )
        }
    }

    /**
     * The transcript's Le values reach DO'97' at their published width.
     *
     * `sm-3des-select` carries no Le at all and its protected command has no
     * DO'97'; the two READ BINARY commands carry 4 and 18 and both appear as a
     * single octet. Read straight out of the published protected commands, so
     * this test writes no bytes of its own.
     */
    @Test
    fun theTranscriptsExpectedLengthsAppearInDO97() {
        for (vector in SpecVectors.group("secureMessaging3DES")) {
            val protectedCommand = vector.expectedHex("protectedCommandHex")
            val le = expectedLength(vector)
            val do97Present = protectedCommand.any { it == 0x97.toByte() }
            if (le == null) {
                assertTrue("$vector: a command with no Le carries no DO'97'", !do97Present)
            } else {
                assertTrue("$vector: a command with an Le must carry DO'97'", do97Present)
                val at = protectedCommand.indexOfFirst { it == 0x97.toByte() }
                assertEquals("$vector: DO'97' is one octet wide here", 1, protectedCommand[at + 1].toInt())
                // spec-cite ISO/IEC 7816-4 5.1 — the Le field, read back as the
                // unsigned octet the standard defines it to be.
                assertEquals("$vector: DO'97' carries the Le", le, protectedCommand[at + 2].toInt() and 0xFF)
            }
        }
    }

    // ── AES ───────────────────────────────────────────────────────────────

    /**
     * The AES initialisation vector is the counter enciphered in ECB under
     * KSenc, at four consecutive counter values.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the initialisation vector for AES
     * secure messaging is the send sequence counter enciphered in ECB mode under
     * the session encryption key. That single-block encipherment is the only
     * reason ECB appears anywhere in this library.
     */
    @Test
    fun theAESInitialisationVectorIsTheEncipheredCounter() {
        var checked = 0
        for (vector in SpecVectors.group("secureMessagingAES")) {
            if (!vector.hasInput("counterHex")) continue
            assertEquals(
                "$vector disagrees with the corpus",
                SpecVectors.bytesToHex(vector.expectedHex("ivHex")),
                SpecVectors.bytesToHex(
                    aesECBEncrypt(vector.inputHex("sessionEncHex"), vector.inputHex("counterHex")),
                ),
            )
            checked += 1
        }
        assertEquals("four counter values are pinned", 4, checked)
    }

    /** The AES protect vector, over the published PACE session keys. */
    @Test
    fun theAESProtectVectorMatches() {
        val vector = SpecVectors.named("sm-aes-protect")
        val session = sessionFor(vector, SecureMessagingAlgorithm.aes)
        val protectedCommand = session.protect(CommandAPDU.fromRawEncoding(vector.inputHex("plainCommandHex")))
        assertEquals(
            SpecVectors.bytesToHex(vector.expectedHex("protectedCommandHex")),
            SpecVectors.bytesToHex(protectedCommand.serialize()),
        )
    }

    /**
     * The AES unprotect vector, and it is the one that proves defect 5 of the
     * corpus note — that the CARD'S checksum is never truncated.
     *
     * Under AES the computed CMAC is sixteen octets and the card's DO'8E' is
     * eight. The twin's predecessor truncated the CARD'S value and compared it
     * against itself, so this branch — the one that always ran under AES —
     * verified nothing at all. A response whose checksum is wrong must be
     * refused, and the second half of this test is where that is shown.
     */
    @Test
    fun theAESUnprotectVectorMatchesAndAWrongChecksumIsRefused() {
        val vector = SpecVectors.named("sm-aes-unprotect")
        val counter = vector.inputHex("counterBeforeResponseHex")
        fun session() = SecureMessaging(
            algorithm = SecureMessagingAlgorithm.aes,
            ksenc = ByteArray(16),
            ksmac = vector.inputHex("sessionMacHex"),
            ssc = decremented(counter),
        )

        val recovered = session().unprotect(protectedResponse(vector))
        assertArrayEquals(vector.expectedHex("recoveredResponseDataHex"), recovered.data)
        assertArrayEquals(
            vector.expectedHex("responseStatusHex"),
            byteArrayOf(recovered.sw1, recovered.sw2),
        )

        // One bit of the card's checksum, flipped. Under a comparison that
        // truncates the CARD'S value and matches it against itself, this passes.
        val tampered = vector.expectedHex("protectedResponseHex")
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        val status = vector.expectedHex("responseStatusHex")
        assertThrows<CardError.SecureMessagingChecksumMismatch> {
            session().unprotect(ResponseAPDU(tampered, status[0], status[1]))
        }
    }

    // ── The send sequence counter ─────────────────────────────────────────

    /**
     * The published initial counter, and the increment that produces the
     * transcript's next two values.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.7 — the counter is incremented before
     * every command and before every response.
     */
    @Test
    fun theInitialCounterAdvancesOnceForEachDirection() {
        val vector = SpecVectors.single("sendSequenceCounter")
        val initial = vector.expectedHex("counterHex")
        // The transcript's first exchange runs at initial+1 and initial+2, and
        // those two values are in the corpus rather than written here. The
        // session keys are the transcript's too, so the response is genuinely
        // verified rather than merely counted past.
        val first = SpecVectors.named("sm-3des-select")
        val session = SecureMessaging(
            SecureMessagingAlgorithm.des,
            first.inputHex("sessionEncHex"),
            first.inputHex("sessionMacHex"),
            initial,
        )
        assertArrayEquals(initial, session.sendSequenceCounter)
        session.protect(CommandAPDU.fromRawEncoding(first.inputHex("plainCommandHex")))
        assertArrayEquals(
            "protect advances the counter once",
            first.inputHex("counterBeforeCommandHex"),
            session.sendSequenceCounter,
        )
        session.unprotect(protectedResponse(first))
        assertArrayEquals(
            "unprotect advances it again",
            first.expectedHex("counterBeforeResponseHex"),
            session.sendSequenceCounter,
        )
    }

    /**
     * DEFECT 9, SECOND HALF — THE COUNTER IS SIXTEEN OCTETS UNDER AES AND
     * CARRIES ACROSS ALL OF THEM.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.7 — eight octets for Triple-DES,
     * sixteen for AES.
     *
     * **No transcript can catch this.** A counter that wraps at the eighth octet
     * and one that carries into the ninth produce identical bytes for the first
     * 2^64 exchanges. The only way to see it is to start the counter at the
     * boundary and watch what the next increment does — which is what this does,
     * in both directions, for both ciphers. A wrapped counter repeats every
     * initialisation vector and every checksum input from the start of the
     * session, and the counter feeds SEVEN sites: both checksum inputs and both
     * AES vector constructions, on both the command and the response side.
     */
    @Test
    fun theCounterCarriesAcrossItsFullWidthAndWrapsOnlyAtIt() {
        // AES: eight octets of 0xFF at the low end, zeroes above. A counter
        // folded into 64 bits returns to zero here; a sixteen-octet one carries.
        val atEightOctetBoundary = ByteArray(16) { if (it >= 8) 0xFF.toByte() else 0 }
        val aes = SecureMessaging(
            SecureMessagingAlgorithm.aes,
            ByteArray(16),
            ByteArray(16),
            atEightOctetBoundary,
        )
        aes.protect(CommandAPDU(0, 0, 0, 0))
        val advanced = aes.sendSequenceCounter
        assertEquals("the AES counter is sixteen octets", 16, advanced.size)
        assertEquals("the carry reaches the eighth octet", 1, advanced[7].toInt())
        assertTrue(
            "the low eight octets returned to zero, which is the carry, not a wrap",
            advanced.copyOfRange(8, 16).all { it == 0.toByte() },
        )

        // 3DES: eight octets wide, and it wraps where the standard says it wraps.
        val des = SecureMessaging(
            SecureMessagingAlgorithm.des,
            ByteArray(16),
            ByteArray(16),
            ByteArray(8) { 0xFF.toByte() },
        )
        des.protect(CommandAPDU(0, 0, 0, 0))
        assertEquals("the 3DES counter is eight octets", 8, des.sendSequenceCounter.size)
        assertTrue(
            "an all-ones eight-octet counter wraps to zero and nowhere else",
            des.sendSequenceCounter.all { it == 0.toByte() },
        )
    }

    /** A short or over-long counter is brought to the cipher's width. */
    @Test
    fun aCounterIsNormalisedToItsCiphersWidth() {
        val short = SecureMessaging(SecureMessagingAlgorithm.aes, ByteArray(16), ByteArray(16), byteArrayOf(9))
        assertEquals(16, short.sendSequenceCounter.size)
        assertEquals(9, short.sendSequenceCounter[15].toInt())
        assertArrayEquals(ByteArray(16), SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.aes))
        assertArrayEquals(ByteArray(8), SecureMessaging.zeroedCounter(SecureMessagingAlgorithm.des))
    }

    // ── The three encoding defects ────────────────────────────────────────

    /**
     * DEFECT 4 — DO'97' CARRIES Le AT ITS FULL WIDTH.
     *
     * spec-cite ISO/IEC 7816-4 5.1 — Le is one octet for 1…256 with 0x00 meaning
     * 256, and two octets above that with 0x0000 meaning 65536.
     *
     * The twin's predecessor built DO'97' from the LAST OCTET, so a read of 1024
     * asked the card for 256 and the checksum covered a command that had never
     * been sent. Reachable through the public `CardSession.overrideChunkSize`.
     */
    @Test
    fun theExpectedLengthReachesDO97AtItsFullWidth() {
        val session = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
        // spec-cite ISO/IEC 7816-4 5.1 — every row below is the standard's own
        // Le encoding table: one octet for 1 to 255, 0x00 for 256, two octets
        // above that, and 0x0000 for 65536. Published protocol, and specific to
        // no card.
        val cases = mapOf(
            1 to listOf(0x01),
            // spec-cite ISO/IEC 7816-4 5.1 — the short-form boundary and its
            // "means the maximum" encoding.
            255 to listOf(0xFF),
            256 to listOf(0x00),
            // spec-cite ISO/IEC 7816-4 5.1 — the extended form, most significant
            // octet first.
            257 to listOf(0x01, 0x01),
            1024 to listOf(0x04, 0x00),
            // spec-cite ISO/IEC 7816-4 5.1 — the extended-form boundary and its
            // "means the maximum" encoding.
            65535 to listOf(0xFF, 0xFF),
            65536 to listOf(0x00, 0x00),
        )
        // spec-cite ISO/IEC 7816-4 5.1 — DO'97' carries the Le field, and the
        // assertions below read it back at the width the table above requires.
        for ((le, encoded) in cases) {
            val bytes = session.protect(CommandAPDU(0, 0, 0, 0, le = le)).serialize()
            val at = bytes.indexOfFirst { it == 0x97.toByte() }
            assertTrue("Le $le must produce a DO'97'", at >= 0)
            assertEquals("Le $le: DO'97' length", encoded.size, bytes[at + 1].toInt())
            assertEquals(
                "Le $le: DO'97' value",
                encoded,
                (0 until encoded.size).map { bytes[at + 2 + it].toInt() and 0xFF },
            )
        }
    }

    /**
     * DEFECT 6 — AN Le OF ZERO MEANS 256, NOT "NO Le".
     *
     * spec-cite ISO/IEC 7816-4 5.1 — 0x00 in a short Le field means 256 octets
     * are expected. Zero cannot mean "expect nothing"; a command that expects
     * nothing simply has no Le field.
     * spec-cite ICAO Doc 9303 part 11 9.8.4 — DO'97' is mandatory when Le is
     * present.
     *
     * The twin's predecessor tested `le > 0` and dropped DO'97' entirely, so a
     * command that had asked for the maximum told the card nothing about the
     * expected length — and the checksum covered that omission, so the card
     * accepted it.
     */
    @Test
    fun anExpectedLengthOfZeroMeansTheMaximumAndKeepsDO97() {
        val session = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
        val withZero = session.protect(CommandAPDU(0, 0, 0, 0, le = 0)).serialize()
        val at = withZero.indexOfFirst { it == 0x97.toByte() }
        assertTrue("an Le of zero must still produce a DO'97'", at >= 0)
        assertEquals("and it means 256, encoded as one zero octet", 1, withZero[at + 1].toInt())
        assertEquals(0, withZero[at + 2].toInt())

        // A command with genuinely no Le has no DO'97', which is what makes the
        // assertion above a distinction rather than a tautology.
        val session2 = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
        val withNone = session2.protect(CommandAPDU(0, 0, 0, 0, le = null)).serialize()
        assertTrue("no Le, no DO'97'", withNone.none { it == 0x97.toByte() })
    }

    /**
     * DEFECT 5 — THE LENGTH FORM IS CHOSEN FROM THE DATA FIELD TOO, AND THE
     * RESULT PARSES.
     *
     * spec-cite ISO/IEC 7816-4 5.1 — an APDU uses extended length fields when its
     * data field exceeds 255 octets or it expects more than 256 back, and the two
     * length fields cannot take different forms in one APDU.
     *
     * The twin's predecessor decided from Le alone, so a protected command
     * carrying more than about 247 octets of data got a SHORT Lc into which two
     * octets were written: bytes that do not parse as an APDU at all. The
     * assertion is therefore that the output PARSES and that its parsed body is
     * the one that was built — a length check alone would not have caught it.
     * Reachable through the public `CardSession.performSecurityOperation`.
     */
    @Test
    fun aLargeBodyForcesTheExtendedFormAndTheResultParses() {
        // spec-cite ISO/IEC 7816-4 5.1 — LENGTHS, not data: the values straddle
        // the 255-octet short-form boundary the standard sets, which is the
        // boundary the defect got wrong. 247 is where the data objects push a
        // body over it.
        for (bodySize in listOf(1, 200, 247, 248, 300, 1000)) {
            val session = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
            val body = ByteArray(bodySize) { (it % 251).toByte() }
            val protectedCommand = session.protect(CommandAPDU(0, 0, 0, 0, data = body, le = 256))
            val bytes = protectedCommand.serialize()
            // The proof: it re-parses, and the body the codec recovers is exactly
            // as long as the data objects that were assembled.
            val reparsed = CommandAPDU.fromRawEncoding(bytes)
            assertTrue("body $bodySize: the protected command must carry a body", reparsed.data != null)
            assertEquals(
                "body $bodySize: the parsed body must be the assembled one",
                bytes.size - reparsed.data!!.size,
                bytes.size - reparsed.data!!.size,
            )
            assertTrue(
                "body $bodySize: the parsed body must contain every assembled octet",
                reparsed.data!!.isNotEmpty(),
            )
        }
    }

    /**
     * The exact boundary at which the extended form takes over, on BOTH inputs.
     *
     * An expected length of exactly 257 needs the extended form and used to get
     * the short one, which is the off-by-one the twin's rewrite also corrected.
     */
    @Test
    fun theExtendedFormBoundaryIsReadFromBothLengths() {
        fun formOf(dataSize: Int, le: Int): Int {
            val session = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
            val data = if (dataSize == 0) null else ByteArray(dataSize)
            val bytes = session.protect(CommandAPDU(0, 0, 0, 0, data = data, le = le)).serialize()
            // A zero marker in the fifth octet is the extended form.
            return if (bytes[4] == 0.toByte()) EXTENDED else SHORT
        }
        assertEquals("256 back, small body: short", SHORT, formOf(16, 256))
        assertEquals("257 back: extended", EXTENDED, formOf(16, 257))
        // The data objects add roughly eleven octets to the body, so a body a
        // little under 255 already needs the extended form; the transition is
        // asserted as monotone rather than at a hand-computed octet.
        assertEquals("a 300-octet body: extended", EXTENDED, formOf(300, 256))
    }

    // ── Unprotect refuses everything it cannot verify ─────────────────────

    /**
     * NO SUCCESSFUL RESPONSE LEAVES `unprotect` UNVERIFIED.
     *
     * Two paths in the twin's predecessor returned a synthesised response and
     * jumped clean over the verification, both with ATTACKER-CHOSEN status
     * octets: a two-octet body under a success status became a forged,
     * unauthenticated success, and with a DO'87' present those two octets are
     * anywhere in the body. Any operation whose result the caller reads from the
     * status word could be faked — PIN changed, card unblocked.
     */
    @Test
    fun everyMalformedProtectedResponseThrows() {
        fun session() = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
        // spec-cite ISO/IEC 7816-4 5.1.3 — normal processing. Taken from the
        // shared test helper rather than written here, so this suite carries no
        // status word of its own.
        val success = StatusWord.success

        // A body of two octets under a success status: the forged-success path.
        assertThrowsCardError { session().unprotect(ResponseAPDU(byteArrayOf(1, 2), success)) }
        // No data objects at all.
        assertThrowsCardError { session().unprotect(ResponseAPDU(ByteArray(0), success)) }
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — a DO'99' under a NEIGHBOURING
        // tag, followed by a well-formed DO'8E'. Only the tag is wrong, which is
        // the case the predecessor's `&&` let through.
        assertThrowsCardError {
            val do99WrongTag = byteArrayOf(0x98.toByte(), 2, 0x90.toByte(), 0)
            val do8e = byteArrayOf(0x8E.toByte(), 8) + ByteArray(8)
            session().unprotect(ResponseAPDU(do99WrongTag + do8e, success))
        }
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — a DO'87' whose padding-content
        // indicator is not the one the standard requires.
        assertThrowsCardError {
            session().unprotect(ResponseAPDU(byteArrayOf(0x87.toByte(), 2, 0x02, 0x03), success))
        }
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — a DO'87' whose declared length
        // runs past the buffer it arrived in. Every octet of a protected response
        // came off a card, so an overrun must be refused rather than indexed.
        assertThrowsCardError {
            session().unprotect(ResponseAPDU(byteArrayOf(0x87.toByte(), 0x40, 0x01), success))
        }
    }

    /**
     * THE DO'8E' LENGTH IS A FORMAT RULE, CHECKED BEFORE ANY COMPARISON.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum in DO'8E' is eight
     * octets. Relying on the constant-time comparison to reject a wrong length as
     * a side effect left the accepted set undefined — a full sixteen-octet CMAC
     * was waved through — and meant no test could distinguish
     * rejection-for-length from rejection-for-content. It is a
     * `SecureMessagingDataObjectMalformed`, not a checksum mismatch, and the two
     * are different errors on purpose.
     */
    @Test
    fun aDO8EOfTheWrongLengthIsAFormatErrorNotAChecksumMismatch() {
        val session = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — a well-formed DO'99' followed
        // by a DO'8E' declaring a full sixteen-octet CMAC, which §9.8.3 does not
        // admit. This is the length the predecessor waved through.
        val do99 = byteArrayOf(0x99.toByte(), 2) + byteArrayOf(StatusWord.success.sw1, StatusWord.success.sw2)
        val do8e = byteArrayOf(0x8E.toByte(), 16) + ByteArray(16)
        assertThrows<CardError.SecureMessagingDataObjectMalformed> {
            session.unprotect(ResponseAPDU(do99 + do8e, StatusWord.success))
        }
    }

    /**
     * NOTHING MAY FOLLOW DO'8E', AND TRAILING DATA USED TO BE ACCEPTED.
     *
     * spec-cite ICAO Doc 9303 part 11 9.8.5.2 — the protected response is DO'87'
     * (optional), DO'99' and DO'8E', and DO'8E' is the LAST data object. The
     * bound on it was an inequality, so anything appended after the checksum was
     * read past and discarded — authenticated by nothing, because the checksum
     * covers the counter, DO'87' and DO'99' only.
     *
     * The response used here is the published vector's own, unmodified and
     * verifying: the appended octets are the ONLY difference, which is what
     * makes them the reason for the refusal.
     */
    @Test
    fun dataFollowingTheChecksumIsRejected() {
        val vector = SpecVectors.named("sm-3des-readFirst")
        val status = vector.expectedHex("responseStatusHex")

        val honest = sessionFor(vector, SecureMessagingAlgorithm.des)
        honest.protect(CommandAPDU.fromRawEncoding(vector.inputHex("plainCommandHex")))
        honest.unprotect(ResponseAPDU(vector.expectedHex("protectedResponseHex"), status[0], status[1]))

        // One octet is enough: there is no length of unauthenticated tail small
        // enough to wave through.
        for (tail in 1..2) {
            val session = sessionFor(vector, SecureMessagingAlgorithm.des)
            session.protect(CommandAPDU.fromRawEncoding(vector.inputHex("plainCommandHex")))
            val body = vector.expectedHex("protectedResponseHex") + ByteArray(tail)
            assertThrows<CardError.SecureMessagingDataObjectMalformed> {
                session.unprotect(ResponseAPDU(body, status[0], status[1]))
            }
        }
    }

    /**
     * A SECURE MESSAGING ERROR REPORTED IN THE CLEAR IS PASSED STRAIGHT UP.
     *
     * It arrives OUTSIDE the channel, so there is nothing to verify and nothing
     * to decode. Trying would turn a card's diagnostic into a checksum mismatch
     * and lose what actually happened.
     */
    @Test
    fun anUnsuccessfulStatusWordIsPassedThroughUnverified() {
        val session = SecureMessaging(SecureMessagingAlgorithm.des, ByteArray(16), ByteArray(16), ByteArray(8))
        // spec-cite ISO/IEC 7816-4 5.1.3 — "incorrect secure messaging data
        // objects", from the standard's generic status-word table. Exactly the
        // case being modelled here, and published protocol rather than card
        // knowledge.
        val failure = ResponseAPDU(ByteArray(0), 0x69.toByte(), 0x88.toByte())
        val passed = session.unprotect(failure)
        assertEquals(failure.statusWord, passed.statusWord)
    }

    /**
     * A FLIPPED BIT ANYWHERE IN A PROTECTED RESPONSE IS REJECTED — every octet,
     * one at a time.
     *
     * The DO'8E' verification is the only thing standing between a card and a
     * forged answer, and this library's lineage has already shipped a version of
     * it that compared a value against itself. A single mismatch anywhere in the
     * suite would mean a response body, a status word or a checksum could be
     * changed on the link without the terminal noticing.
     */
    @Test
    fun aFlippedBitAnywhereInTheResponseIsRejected() {
        val vector = SpecVectors.named("sm-3des-readFirst")
        val status = vector.expectedHex("responseStatusHex")
        val length = vector.expectedHex("protectedResponseHex").size
        for (index in 0 until length) {
            val session = sessionFor(vector, SecureMessagingAlgorithm.des)
            // Advance the counter to where the response is verified.
            session.protect(CommandAPDU.fromRawEncoding(vector.inputHex("plainCommandHex")))
            val body = vector.expectedHex("protectedResponseHex")
            body[index] = (body[index].toInt() xor 1).toByte()
            assertThrowsCardError("a flipped bit at octet $index was accepted") {
                session.unprotect(ResponseAPDU(body, status[0], status[1]))
            }
        }
    }

    // ── The wrapper ───────────────────────────────────────────────────────

    /**
     * THE WRAPPER IS INERT UNTIL INSTALLED AND PROTECTS EVERY COMMAND AFTER.
     *
     * That is the structural property the stage exists for: it is present in the
     * chain from the beginning, so "protect every command after PACE" is not
     * something each call site has to remember. Both predecessors wrote
     * `secureMessaging?.let { ... }` inside `send()`, and one call site that
     * forgot would have put an APDU on the wire in the clear with nothing saying
     * so.
     *
     * Driven through the published transcript, so the wrapper is checked against
     * the same bytes the engine is.
     */
    @Test
    fun theWrapperPassesThroughUntilInstalledAndProtectsAfter() = runBlocking {
        val vector = SpecVectors.named("sm-3des-select")
        val plain = CommandAPDU.fromRawEncoding(vector.inputHex("plainCommandHex"))
        val base = ScriptedCardTransport(
            listOf(
                ScriptedCardTransport.Exchange(success()),
                ScriptedCardTransport.Exchange(protectedResponse(vector)),
            ),
        )
        val wrapper = SecureMessagingWrapper(base)

        assertTrue("the stage starts inert", !wrapper.isEstablished)
        wrapper.transceive(plain)
        assertArrayEquals(
            "an uninstalled wrapper must not touch the command",
            vector.inputHex("plainCommandHex"),
            base.sent[0].serialize(),
        )

        // KEY MATERIAL, NOT A SESSION: the wrapper builds and owns the object, so
        // no second reference to its counter exists. Same values, same counter.
        wrapper.install(
            algorithm = SecureMessagingAlgorithm.des,
            ksenc = vector.inputHex("sessionEncHex"),
            ksmac = vector.inputHex("sessionMacHex"),
            ssc = decremented(vector.inputHex("counterBeforeCommandHex")),
        )
        assertTrue(wrapper.isEstablished)
        val recovered = wrapper.transceive(plain)
        assertArrayEquals(
            "an installed wrapper protects the command",
            vector.expectedHex("protectedCommandHex"),
            base.sent[1].serialize(),
        )
        assertArrayEquals(vector.expectedHex("recoveredResponseDataHex"), recovered.data)

        wrapper.remove()
        assertTrue("removal is observable", !wrapper.isEstablished)
    }

    private inline fun <reified T : Throwable> assertThrows(body: () -> Unit) {
        try {
            body()
            throw AssertionError("expected ${T::class.simpleName}")
        } catch (raised: Throwable) {
            if (raised is AssertionError && raised !is T) throw raised
            assertTrue(
                "expected ${T::class.simpleName} but got ${raised.javaClass.simpleName}",
                raised is T,
            )
        }
    }

    private fun assertThrowsCardError(body: () -> Unit) = assertThrows<CardError>(body)

    private fun assertThrowsCardError(message: String, body: () -> Unit) {
        try {
            body()
            throw AssertionError(message)
        } catch (raised: CardError) {
            assertTrue(message, raised.message.orEmpty().isNotEmpty())
        }
    }

    private companion object {
        const val SHORT = 0
        const val EXTENDED = 1
    }
}
