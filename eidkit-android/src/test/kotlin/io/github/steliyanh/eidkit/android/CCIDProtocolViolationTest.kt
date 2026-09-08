/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.answer
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.ccidMessage
import io.github.steliyanh.eidkit.android.FakeCCIDBulkLink.Companion.sequenceOf
import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CommandAPDU
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * EVERY SITE THAT RAISES `TransportError.ProtocolViolation`, AND THE REASON EACH
 * ONE CARRIES.
 *
 * ## What this suite is for
 *
 * `CommunicationFailed` carries no reason, so nine distinct CCID protocol
 * violations — a wrong message type, a wrong sequence number, a wrong slot, a
 * declared length this link cannot carry, a reader that contradicts its own
 * declared length, a response chain that never ends, a wait that never ends, a
 * partial command the reader did not ask the rest of, and a reserved command
 * status — all arrived at the caller as ONE reasonless value. **A host could not
 * tell "this reader is broken" from "the cable fell out."** That is worth fixing
 * in a library, and this suite is the proof that it is fixed.
 *
 * `CCIDCardTransportTest` already drives each of these scenarios and asserts the
 * behaviour around it; what it cannot show, one test at a time, is the property
 * that motivated the change. **THE COLLAPSE IS UNDONE ONLY IF THE NINE REASONS
 * ARE NINE DIFFERENT SENTENCES**, and that is a statement about the set. A suite
 * that checked only the TYPE at each site would pass against nine sites that all
 * said nothing at all, which is exactly the state this replaced.
 *
 * ## ANDROID ONLY, AND DELIBERATELY
 *
 * The iOS twin has no equivalent site and must not mirror the case. CoreNFC
 * hands back a decoded `(Data, UInt8, UInt8)`; the ISO 14443-4 framing, block
 * numbering, chaining and waiting-time extension all happen below a closed API,
 * so nothing there reads a frame and nothing there can catch a link
 * contradicting one. See the KDoc on `TransportError.ProtocolViolation` and
 * docs/API-NAMES.md §3.
 *
 * ## The reason is diagnostics, not control flow
 *
 * Nothing in this library branches on it and nothing here suggests anything
 * should — that is the `errMsg == "..."` pattern both predecessors used and
 * war-council.yaml forbids. These assertions read the string; they do not model
 * a caller that would.
 */
class CCIDProtocolViolationTest {

    private fun command(bodySize: Int = 0) = CommandAPDU(
        cla = NEUTRAL,
        ins = NEUTRAL,
        p1 = NEUTRAL,
        p2 = NEUTRAL,
        data = if (bodySize == 0) null else ByteArray(bodySize) { it.toByte() },
    )

    // ── One test per emission site: the case, and the reason it must carry ──

    /** spec-cite USB CCID 1.1 §4.1 — bMessageType. */
    @Test
    fun aWrongMessageTypeIsNamed() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), type = CCIDFrame.RDR_TO_PC_SLOT_STATUS)) }
        val reason = violationOf { CCIDCardTransport(link).transceive(command()) }
        assertTrue(
            "the reason must name the type the reader sent and the one it was asked for: $reason",
            reason.contains("message type ${CCIDFrame.RDR_TO_PC_SLOT_STATUS}") &&
                reason.contains("${CCIDFrame.RDR_TO_PC_DATA_BLOCK}"),
        )
    }

    /** spec-cite USB CCID 1.1 §4.1 — bSeq. The reader answered somebody else's command. */
    @Test
    fun aWrongSequenceNumberIsNamed() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf() + 1)) }
        val reason = violationOf { CCIDCardTransport(link).transceive(command()) }
        assertTrue("the reason must name the sequence number: $reason", reason.contains("sequence number"))
    }

    /** spec-cite USB CCID 1.1 §4.1 — bSlot. */
    @Test
    fun aWrongSlotIsNamed() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), slot = 5)) }
        val reason = violationOf { CCIDCardTransport(link, slot = 1).transceive(command()) }
        assertEquals("the reader answered for slot 5, not slot 1", reason)
    }

    /**
     * spec-cite USB CCID 1.1 §4.1 — dwLength, which is device-supplied and
     * unsigned. NOTHING IS ALLOCATED ON THE READER'S WORD: the buffer is sized by
     * this side and the declared length is compared against it. The reason names
     * both numbers so a host can see which one was absurd.
     */
    @Test
    fun aDeclaredLengthThisLinkCannotCarryIsNamedWithBothNumbers() {
        for (lie in listOf(0xFFFFFFFFL, 0x7FFFFFFFL, 400L)) {
            val link = FakeCCIDBulkLink()
            link.answering = {
                listOf(answer(sequence = it.sequenceOf(), body = ByteArray(2), declaredLength = lie))
            }
            val reason = violationOf { CCIDCardTransport(link).transceive(command()) }
            assertTrue(
                "the reason must name what the reader declared and what the link carries: $reason",
                reason.contains("$lie") && reason.contains("this link carries"),
            )
        }
    }

    /** The reader contradicted its own header. */
    @Test
    fun aReaderThatContradictsItsOwnDeclaredLengthIsNamed() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(answer(sequence = it.sequenceOf(), body = ByteArray(8), declaredLength = 2))
        }
        val reason = violationOf { CCIDCardTransport(link).transceive(command()) }
        assertTrue(
            "the reason must name what arrived and what was declared: $reason",
            reason.contains("sent") && reason.contains("declared"),
        )
    }

    /**
     * spec-cite USB CCID 1.1 §6.2.1 — bChainParameter, the response half.
     *
     * A loop whose exit condition is supplied by the other end is a loop the
     * other end can refuse to end.
     */
    @Test
    fun aResponseChainThatNeverEndsIsNamedWithItsLength() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(answer(sequence = it.sequenceOf(), chain = CCIDFrame.CHAIN_CONTINUES, body = ByteArray(2)))
        }
        val reason = violationOf { CCIDCardTransport(link).transceive(command()) }
        assertTrue(
            "the reason must say how many blocks were chained: $reason",
            reason.contains("response blocks") && reason.contains("without ending the chain"),
        )
    }

    /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus, the time-extension value. */
    @Test
    fun aWaitThatNeverEndsIsNamedWithItsCount() {
        val link = FakeCCIDBulkLink()
        link.answering = { sent ->
            List(WRAP) { answer(sequence = sent.sequenceOf(), commandStatus = MORE_TIME, body = ByteArray(0)) }
        }
        val reason = violationOf { CCIDCardTransport(link).transceive(command()) }
        assertTrue(
            "the reason must say the reader never answered: $reason",
            reason.contains("asked for more time") && reason.contains("without ever answering"),
        )
    }

    /** spec-cite USB CCID 1.1 §6.2.1 — bChainParameter, the empty-body case. */
    @Test
    fun aPartialCommandTheReaderDoesNotAskTheRestOfIsNamed() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf())) }
        val reason = violationOf {
            CCIDCardTransport(link, messageLength = CCIDFrame.HEADER_LENGTH + 4).transceive(command(bodySize = 6))
        }
        assertTrue(
            "the reason must say the command was left unfinished: $reason",
            reason.contains("told the command continues"),
        )
    }

    /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus, the reserved value. */
    @Test
    fun aReservedCommandStatusIsNamed() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), commandStatus = RESERVED_STATUS)) }
        val reason = violationOf { CCIDCardTransport(link).transceive(command()) }
        assertTrue("the reason must name the status: $reason", reason.contains("reserved command status"))
    }

    // ── The property the change exists for ────────────────────────────────

    /**
     * **NINE SITES, NINE DIFFERENT SENTENCES.** This is the assertion that the
     * collapse is undone, and it is the one that cannot be made by looking at a
     * site on its own: nine sites each raising a distinct TYPE-correct value that
     * all read the same would be exactly the state this replaced.
     */
    @Test
    fun everyViolationSiteSaysSomethingDifferent() {
        val reasons = everySite().mapValues { (_, scenario) -> violationOf(scenario) }
        assertEquals("every site must be reachable", SITE_COUNT, reasons.size)
        val distinct = reasons.values.toSet()
        assertEquals(
            "two sites gave the same reason, which is the collapse this case exists to undo: $reasons",
            reasons.size,
            distinct.size,
        )
        for ((site, reason) in reasons) {
            assertTrue("$site gave an empty reason", reason.isNotBlank())
            assertTrue(
                "$site's reason must say what the READER did, not what this library did: \"$reason\"",
                reason.startsWith("the reader"),
            )
        }
    }

    /**
     * THE OTHER HALF OF THE RULE, AND IT IS WHAT KEEPS THE NEW CASE HONEST.
     *
     * A failure that is not a statement about anybody's protocol stays
     * `CommunicationFailed`. A link that stops delivering is not a broken reader
     * — it is the cable falling out, which is the very distinction the new case
     * was added to make. Widening `ProtocolViolation` to cover these would put
     * the two back together under a nicer name.
     */
    @Test
    fun aLinkThatStopsDeliveringIsNotAProtocolViolation() {
        val link = FakeCCIDBulkLink()
        link.answering = { emptyList() }
        assertSame(
            TransportError.CommunicationFailed,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    /** A reader that reported a refusal CORRECTLY did not violate the protocol by doing so. */
    @Test
    fun aRefusalTheReaderDoesNotExplainIsNotAProtocolViolation() {
        val link = FakeCCIDBulkLink()
        link.answering = {
            listOf(
                answer(
                    sequence = it.sequenceOf(),
                    commandStatus = FAILED_STATUS,
                    body = ByteArray(0),
                ),
            )
        }
        assertSame(
            TransportError.CommunicationFailed,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    /** A message that stops part way through its header never reaches a protocol decision. */
    @Test
    fun aMessageThatStopsInsideItsHeaderIsNotAProtocolViolation() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(ccidMessage(CCIDFrame.RDR_TO_PC_DATA_BLOCK, it.sequenceOf()).copyOfRange(0, 6)) }
        assertSame(
            TransportError.CommunicationFailed,
            failureOf { CCIDCardTransport(link).transceive(command()) },
        )
    }

    /**
     * The reason travels to the caller as a readable property, not only inside a
     * message. A host that wants to put it in a bug report must not have to parse
     * `toString`.
     */
    @Test
    fun theReasonIsReadableAndAppearsInTheMessage() {
        val link = FakeCCIDBulkLink()
        link.answering = { listOf(answer(sequence = it.sequenceOf(), slot = 5)) }
        val failure = failureOf { CCIDCardTransport(link, slot = 1).transceive(command()) }
        val violation = failure as TransportError.ProtocolViolation
        assertEquals("the reader answered for slot 5, not slot 1", violation.reason)
        assertTrue(
            "the message must carry the reason too: ${violation.message}",
            violation.message?.contains(violation.reason) == true,
        )
    }

    // ── Scaffolding ───────────────────────────────────────────────────────

    private fun everySite(): Map<String, suspend () -> Any?> = mapOf(
        "wrong message type" to {
            val link = FakeCCIDBulkLink()
            link.answering = { listOf(answer(sequence = it.sequenceOf(), type = CCIDFrame.RDR_TO_PC_SLOT_STATUS)) }
            CCIDCardTransport(link).transceive(command())
        },
        "wrong sequence number" to {
            val link = FakeCCIDBulkLink()
            link.answering = { listOf(answer(sequence = it.sequenceOf() + 1)) }
            CCIDCardTransport(link).transceive(command())
        },
        "wrong slot" to {
            val link = FakeCCIDBulkLink()
            link.answering = { listOf(answer(sequence = it.sequenceOf(), slot = 5)) }
            CCIDCardTransport(link, slot = 1).transceive(command())
        },
        "a declared length this link cannot carry" to {
            val link = FakeCCIDBulkLink()
            link.answering = {
                listOf(answer(sequence = it.sequenceOf(), body = ByteArray(2), declaredLength = 400L))
            }
            CCIDCardTransport(link).transceive(command())
        },
        "a reader contradicting its own declared length" to {
            val link = FakeCCIDBulkLink()
            link.answering = {
                listOf(answer(sequence = it.sequenceOf(), body = ByteArray(8), declaredLength = 2))
            }
            CCIDCardTransport(link).transceive(command())
        },
        "a response chain that never ends" to {
            val link = FakeCCIDBulkLink()
            link.answering = {
                listOf(answer(sequence = it.sequenceOf(), chain = CCIDFrame.CHAIN_CONTINUES, body = ByteArray(2)))
            }
            CCIDCardTransport(link).transceive(command())
        },
        "a wait that never ends" to {
            val link = FakeCCIDBulkLink()
            link.answering = { sent ->
                List(WRAP) { answer(sequence = sent.sequenceOf(), commandStatus = MORE_TIME, body = ByteArray(0)) }
            }
            CCIDCardTransport(link).transceive(command())
        },
        "a partial command the reader did not ask the rest of" to {
            val link = FakeCCIDBulkLink()
            link.answering = { listOf(answer(sequence = it.sequenceOf())) }
            CCIDCardTransport(link, messageLength = CCIDFrame.HEADER_LENGTH + 4).transceive(command(bodySize = 6))
        },
        "a reserved command status" to {
            val link = FakeCCIDBulkLink()
            link.answering = { listOf(answer(sequence = it.sequenceOf(), commandStatus = RESERVED_STATUS)) }
            CCIDCardTransport(link).transceive(command())
        },
    )

    private fun violationOf(body: suspend () -> Any?): String {
        val failure = failureOf(body)
        assertTrue(
            "expected a ProtocolViolation, got ${failure::class.simpleName}: $failure",
            failure is TransportError.ProtocolViolation,
        )
        return (failure as TransportError.ProtocolViolation).reason
    }

    private fun failureOf(body: suspend () -> Any?): Throwable = try {
        runBlocking { body() }
        throw AssertionError("expected a failure and none was raised")
    } catch (failure: Throwable) {
        if (failure is AssertionError) throw failure
        failure
    }

    private companion object {
        /** No test here cares what a command header says, so none of them is a value. */
        const val NEUTRAL: Byte = 0

        /** bSeq is one byte, so it wraps here. */
        const val WRAP = 256

        /** Every site in `CCIDCardTransport` that raises a protocol violation. */
        const val SITE_COUNT = 9

        /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus: failed. */
        const val FAILED_STATUS = 1

        /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus: more time requested. */
        const val MORE_TIME = 2

        /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus: the reserved value. */
        const val RESERVED_STATUS = 3
    }
}
