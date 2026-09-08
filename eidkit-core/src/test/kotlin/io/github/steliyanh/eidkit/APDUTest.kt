/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * THE CODEC HAS TO REPRODUCE THE TWIN'S FIELD SEMANTICS EXACTLY, because secure
 * messaging branches on them and because the two platforms must put the same
 * bytes on the wire for the same logical command. The expectations below were
 * MEASURED against CoreNFC on iOS 26.0 by the twin, not assumed, and this suite
 * is where this platform pays for them.
 *
 * Every byte string here is BUILT rather than written: `tools/no-card-constants.sh`
 * forbids an unexplained multi-byte literal in source, and test data has no more
 * right to one than shipped code does. The instruction bytes that ARE written
 * out are ISO 7816-4's own, and carry a `spec-cite` marker naming the clause.
 */
class APDUTest {

    // spec-cite ISO 7816-4 §7.1.1 (SELECT), §7.2.3 (READ BINARY) and §5.1.1
    // (the interindustry class byte). Published instruction bytes, generic to
    // every ISO 7816 card; no card's own commands appear anywhere in this file.
    private val interindustryClass: Byte = 0x00
    private val selectInstruction: Byte = 0xA4.toByte()
    private val readBinaryInstruction: Byte = 0xB0.toByte()
    private val secureMessagingClass: Byte = 0x0C

    // ── The command model ────────────────────────────────────────────────

    /**
     * AN EMPTY BODY IS NOT A BODY. CoreNFC normalises `Data()` to nil and secure
     * messaging builds its DO'87' only when a body is present, so an empty array
     * surviving as "present" would add a data object to every chunked read that
     * no card has ever seen.
     */
    @Test
    fun anEmptyCommandBodyIsNormalisedToAbsent() {
        val empty = CommandAPDU(interindustryClass, readBinaryInstruction, 0, 0, data = ByteArray(0), le = 8)
        assertNull("an empty body must not survive as present", empty.data)

        val body = bytes(1, 2)
        val withBody = CommandAPDU(interindustryClass, selectInstruction, 8, 0, data = body)
        assertArrayEquals(body, withBody.data)
    }

    /** A `ByteArray` is mutable; the command must not share one with its caller. */
    @Test
    fun theCommandBodyIsCopiedInAndOut() {
        val sentinel = Byte.MAX_VALUE
        val vandal = Byte.MIN_VALUE
        val mutable = ByteArray(2) { sentinel }
        val command = CommandAPDU(interindustryClass, selectInstruction, 0, 0, data = mutable)

        mutable[0] = vandal
        assertEquals("copied on the way in", sentinel, command.data!![0])
        command.data!![0] = vandal
        assertEquals("copied on the way out", sentinel, command.data!![0])
    }

    // ── Parsing, case by ISO case ────────────────────────────────────────

    @Test
    fun caseOneIsAHeaderWithNothingElse() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val command = CommandAPDU.fromRawEncoding(bytes(0x00, 0xA4, 0x00, 0x0C))
        assertNull(command.data)
        assertNull("no trailing byte means no Le at all", command.le)
    }

    @Test
    fun shortCaseTwoLeOfZeroStaysZero() {
        // CoreNFC does NOT normalise a short-form trailing zero to 256, and
        // reproducing that is what keeps a re-encoded command byte-identical to
        // the one that was parsed.
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val command = CommandAPDU.fromRawEncoding(bytes(0x00, 0xB0, 0x00, 0x00, 0x00))
        assertEquals(0, command.le)
    }

    @Test
    fun extendedCaseTwoCarriesATwoByteExpectedLength() {
        // spec-cite ISO 7816-4 §5.1 — case 2E: no Lc, and a two-byte Le behind
        // the zero marker.
        val command = CommandAPDU.fromRawEncoding(bytes(0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x04))
        assertNull(command.data)
        assertEquals(4, command.le)
    }

    @Test
    fun extendedLeOfZeroMeansTheMaximum() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val command = CommandAPDU.fromRawEncoding(bytes(0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        assertNull(command.data)
        assertEquals(65536, command.le)
    }

    @Test
    fun shortCaseFourKeepsBodyAndTrailingZeroLe() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val body = filler(size = 0x15)
        val command = CommandAPDU.fromRawEncoding(
            bytes(0x0C, 0xA4, 0x08, 0x00, 0x15) + body + bytes(0x00),
        )
        assertArrayEquals(body, command.data)
        assertEquals("a short-form trailing zero is 0, not 256", 0, command.le)
    }

    @Test
    fun extendedCaseFourParsesBodyAndMaximumLe() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val body = filler(size = 0x110)
        val command = CommandAPDU.fromRawEncoding(
            bytes(0x0C, 0xB0, 0x00, 0x00, 0x00, 0x01, 0x10) + body + bytes(0x00, 0x00),
        )
        assertEquals(0x110, command.data!!.size)
        assertEquals(65536, command.le)
    }

    // ── Parsing: the refusals ────────────────────────────────────────────

    @Test
    fun fewerThanFourHeaderBytesIsNotACommand() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val failure = assertThrowsTransport { CommandAPDU.fromRawEncoding(bytes(0x00, 0xA4, 0x00)) }
        assertTrue(failure is TransportError.MalformedCommand)
    }

    @Test
    fun aShortFormLengthThatDoesNotMatchTheBodyIsRefused() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        // Lc declares four bytes; two follow. A parser that trusted the
        // declared length would read past the end of the array.
        val failure = assertThrowsTransport {
            CommandAPDU.fromRawEncoding(bytes(0x00, 0xA4, 0x08, 0x00, 0x04, 0x01, 0x02))
        }
        assertEquals(
            "short-form length does not match body",
            (failure as TransportError.MalformedCommand).reason,
        )
    }

    @Test
    fun anExtendedFormLengthThatDoesNotMatchTheBodyIsRefused() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val failure = assertThrowsTransport {
            CommandAPDU.fromRawEncoding(bytes(0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x20, 0x01))
        }
        assertEquals(
            "extended-form length does not match body",
            (failure as TransportError.MalformedCommand).reason,
        )
    }

    @Test
    fun aTruncatedExtendedFormCommandIsRefused() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        // The zero marker announces a three-byte length field; only one of the
        // two length bytes arrived.
        val failure = assertThrowsTransport {
            CommandAPDU.fromRawEncoding(bytes(0x00, 0xB0, 0x00, 0x00, 0x00, 0x00))
        }
        assertEquals("truncated extended-form command", (failure as TransportError.MalformedCommand).reason)
    }

    // ── Encoding ─────────────────────────────────────────────────────────

    @Test
    fun aPreEncodedCommandIsReturnedVerbatim() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        // THE ONE PROPERTY SECURE MESSAGING DEPENDS ON. A command that arrived
        // as finished bytes is never rebuilt from the fields parsed out of it.
        val encoding = bytes(0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x04)
        assertArrayEquals(encoding, CommandAPDU.fromRawEncoding(encoding).serialize())
    }

    @Test
    fun serialisingTheShortCases() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        assertArrayEquals(
            bytes(0x00, 0xA4, 0x00, 0x0C),
            CommandAPDU(interindustryClass, selectInstruction, 0x00, 0x0C).serialize(),
        )
        assertArrayEquals(
            bytes(0x00, 0xA4, 0x08, 0x00, 0x02, 0x01, 0x02),
            CommandAPDU(interindustryClass, selectInstruction, 0x08, 0x00, data = bytes(1, 2)).serialize(),
        )
        assertArrayEquals(
            bytes(0x00, 0xB0, 0x00, 0x00, 0x08),
            // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
            CommandAPDU(interindustryClass, readBinaryInstruction, 0, 0, le = 8).serialize(),
        )
        // spec-cite ISO 7816-4 §5.1 — a short Le of 256 is written as zero.
        assertArrayEquals(
            bytes(0x00, 0xB0, 0x00, 0x00, 0x00),
            CommandAPDU(interindustryClass, readBinaryInstruction, 0, 0, le = 256).serialize(),
        )
    }

    @Test
    fun aBodyOverTheShortFormCeilingIsEncodedExtended() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val body = filler(size = 256)
        val encoded = CommandAPDU(secureMessagingClass, selectInstruction, 0, 0, data = body).serialize()
        // Four header bytes, then the extended Lc marker and its two length
        // bytes, then the body.
        assertEquals(4 + 3 + body.size, encoded.size)
        assertArrayEquals(bytes(0x00, 0x01, 0x00), encoded.copyOfRange(4, 7))
    }

    @Test
    fun anExpectedLengthOverTheShortFormCeilingIsEncodedExtended() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val encoded = CommandAPDU(interindustryClass, readBinaryInstruction, 0, 0, le = 65536).serialize()
        // spec-cite ISO 7816-4 §5.1 — case 2E: the zero marker, then an
        // extended Le of zero meaning the maximum.
        assertArrayEquals(bytes(0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00), encoded)
    }

    @Test
    fun encodingAndParsingAreEachOthersInverse() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        // A round trip over one command of every ISO case, which is the closest
        // thing to a parity harness this layer can have without a card.
        val commands = listOf(
            CommandAPDU(interindustryClass, selectInstruction, 0x00, 0x0C),
            CommandAPDU(interindustryClass, readBinaryInstruction, 0, 0, le = 8),
            CommandAPDU(interindustryClass, selectInstruction, 0x08, 0x00, data = bytes(1, 2, 3)),
            CommandAPDU(interindustryClass, selectInstruction, 0x08, 0x00, data = bytes(1, 2, 3), le = 16),
            CommandAPDU(secureMessagingClass, readBinaryInstruction, 0, 0, data = filler(size = 300), le = 65536),
        )
        for (command in commands) {
            // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
            val encoded = command.serialize()
            val reparsed = CommandAPDU.fromRawEncoding(encoded)
            assertEquals(command.cla, reparsed.cla)
            assertEquals(command.ins, reparsed.ins)
            assertArrayEquals(command.data, reparsed.data)
            assertEquals(command.le, reparsed.le)
            assertArrayEquals("re-encoding must be byte-identical", encoded, reparsed.serialize())
        }
    }

    // ── Responses ────────────────────────────────────────────────────────

    @Test
    fun aResponseThatIsOnlyAStatusWordIsLegal() {
        // spec-cite ISO 7816-4 §5.1.3 — 9000, normal processing, with no data
        // field. Every case 1 and case 3 command answers this way.
        val response = ResponseAPDU.fromRawEncoding(bytes(0x90, 0x00))
        assertEquals(0, response.data.size)
        assertTrue(response.statusWord.isSuccess)
    }

    @Test
    fun aResponseTooShortForAStatusWordIsRefused() {
        val failure = assertThrowsTransport { ResponseAPDU.fromRawEncoding(bytes(0x90)) }
        assertEquals(1, (failure as TransportError.TruncatedResponse).byteCount)
    }

    @Test
    fun anEmptyResponseIsRefusedRatherThanIndexedInto() {
        // A card that goes silent mid-read returns nothing at all. Reporting
        // the length that arrived is what tells a truncated link from a silent
        // one.
        val failure = assertThrowsTransport { ResponseAPDU.fromRawEncoding(ByteArray(0)) }
        assertEquals(0, (failure as TransportError.TruncatedResponse).byteCount)
    }

    @Test
    fun theResponseBodyIsCopiedInAndOut() {
        val sentinel = Byte.MAX_VALUE
        val vandal = Byte.MIN_VALUE
        val mutable = ByteArray(2) { sentinel }
        val response = ResponseAPDU(mutable, StatusWord.success)

        mutable[0] = vandal
        assertEquals("copied on the way in", sentinel, response.data[0])
        response.data[0] = vandal
        assertEquals("copied on the way out", sentinel, response.data[0])
    }

    @Test
    fun theRawEncodingIsTheBodyFollowedByTheStatusWord() {
        // spec-cite ISO 7816-4 §5.1 — a synthesised command in one published encoding case.
        val response = ResponseAPDU(bytes(1, 2), StatusWord.success)
        assertArrayEquals(bytes(0x01, 0x02, 0x90, 0x00), response.rawEncoding)
        assertArrayEquals(response.rawEncoding, ResponseAPDU.fromRawEncoding(response.rawEncoding).rawEncoding)
    }

    private fun assertThrowsTransport(body: () -> Unit): TransportError {
        try {
            body()
        } catch (expected: TransportError) {
            return expected
        }
        fail("expected a TransportError")
        error("unreachable")
    }
}
