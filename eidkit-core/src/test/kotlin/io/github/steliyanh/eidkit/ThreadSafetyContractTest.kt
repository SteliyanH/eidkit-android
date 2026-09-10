/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.operations.ContextKey
import io.github.steliyanh.eidkit.profile.CardKeyType
import io.github.steliyanh.eidkit.profile.OperationContext
import io.github.steliyanh.eidkit.profile.RuntimeValue
import io.github.steliyanh.eidkit.profile.ValueProvenance
import io.github.steliyanh.eidkit.session.CardConnection
import io.github.steliyanh.eidkit.session.CardSessionStatus
import io.github.steliyanh.eidkit.session.DirectCardConnection
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
import io.github.steliyanh.eidkit.transport.wrappers.RecordingWrapper
import io.github.steliyanh.eidkit.transport.wrappers.ReplayTransport
import io.github.steliyanh.eidkit.transport.wrappers.TranscriptEntry
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * PINS THE PARTS OF docs/API-NAMES.md §1.1 THAT ARE ALREADY BUILT.
 *
 * On iOS most of §1.1 is compiler-checked and `CardConnectionTests` only has to
 * pin the list of conformances. Kotlin has no `Sendable`, so **there is nothing
 * to check and no compiler will ever mention it** — the JVM will publish a
 * half-constructed object to another thread without a word. These tests are the
 * substitute for that compiler, for the two properties that are behaviour rather
 * than shape.
 */
class ThreadSafetyContractTest {

    /**
     * THE WRAPPER FROM `docs/HOST-NFC-SESSION.md`.
     *
     * Here so the documented pattern is compiled by this suite and cannot rot
     * against the API it is written to. The document shows the same class with
     * its constructor parameters on separate lines, which is the same code;
     * ktlint wraps a signature that fits within the line limit differently from
     * how a document reads best, and only one of those two can be canonical
     * here. `withTransport` FORWARDS: that single
     * line is the whole reason the refusal survives delegation, and
     * [aDelegatingConnectionKeepsTheRefusal] is what will notice if somebody
     * "simplifies" it into holding its own transport.
     */
    private class ReportingConnection(transport: CardTransport, private val onStatus: (CardSessionStatus) -> Unit) :
        CardConnection {

        private val base = DirectCardConnection(transport)

        val statuses: List<CardSessionStatus> get() = base.statuses

        override suspend fun <T> withTransport(body: suspend (CardTransport) -> T): T = base.withTransport(body)

        override fun report(status: CardSessionStatus) {
            base.report(status)
            onStatus(status)
        }
    }

    private object NoTransport : CardTransport {
        override val capabilities = CardTransportCapabilities(
            maxCommandLength = 261,
            maxResponseLength = 258,
            supportsExtendedLength = false,
        )

        override suspend fun transceive(command: CommandAPDU): ResponseAPDU = error("this test never reaches a card")
    }

    /**
     * ONE OPERATION AT A TIME, AND IT IS LIBRARY BEHAVIOUR RATHER THAN HOST
     * ADVICE. A card is a single-session device and so is `IsoDep`: PACE, the
     * secure-messaging send-sequence counter and the PIN retry counter are all
     * card-side state that two interleaved operations corrupt, and the
     * corruption presents as a card fault rather than as a programming error.
     */
    @Test
    fun aSecondConcurrentOperationIsRefusedAndTheFirstIsUndisturbed() = runBlocking {
        val connection = DirectCardConnection(NoTransport)
        val firstIsInside = CompletableDeferred<Unit>()
        val releaseFirst = CompletableDeferred<Unit>()

        val first = async {
            connection.withTransport {
                firstIsInside.complete(Unit)
                releaseFirst.await()
                "first finished"
            }
        }
        firstIsInside.await()

        try {
            connection.withTransport { "second" }
            fail("a second concurrent withTransport must be refused")
        } catch (expected: TransportError.SessionAlreadyInProgress) {
            assertTrue(expected.message!!.isNotEmpty())
        }

        releaseFirst.complete(Unit)
        assertEquals("first finished", first.await())
    }

    /**
     * THE DELEGATING WRAPPER `docs/HOST-NFC-SESSION.md` TELLS A HOST TO WRITE,
     * COMPILED AND EXERCISED HERE SO THE DOCUMENT CANNOT DRIFT FROM THE API.
     *
     * [DirectCardConnection.report] only appends to `statuses`, so a host that
     * wants LIVE progress has to implement [CardConnection] itself and forward
     * [CardConnection.withTransport]. The first host written against the twin
     * worked that out unaided; both documents now show it.
     *
     * **WHAT THIS ASSERTS IS THAT DELEGATION DID NOT DELETE THE REFUSAL.** A
     * wrapper that "delegates" by holding its own transport and calling
     * `body(transport)` directly passes every test that runs one operation at a
     * time, and has silently dropped [TransportError.SessionAlreadyInProgress]
     * — the refusal that lets `CardTransport.transceive` decline to be
     * reentrant. Two taps then interleave on one card and it presents as a card
     * fault. Forwarding to the base is what makes the property survive.
     */
    @Test
    fun aDelegatingConnectionKeepsTheRefusal() = runBlocking {
        val observed = mutableListOf<CardSessionStatus>()
        val connection = ReportingConnection(NoTransport) { observed.add(it) }
        val firstIsInside = CompletableDeferred<Unit>()
        val releaseFirst = CompletableDeferred<Unit>()

        val first = async {
            connection.withTransport {
                firstIsInside.complete(Unit)
                releaseFirst.await()
                "first finished"
            }
        }
        firstIsInside.await()

        try {
            connection.withTransport { "second" }
            fail("a wrapper that forwards withTransport must still refuse overlap")
        } catch (expected: TransportError.SessionAlreadyInProgress) {
            assertTrue(expected.message!!.isNotEmpty())
        }

        releaseFirst.complete(Unit)
        assertEquals("first finished", first.await())
    }

    /**
     * Reporting through the wrapper reaches BOTH destinations.
     *
     * The live callback is why the class exists; the base's snapshot must keep
     * working anyway, because a host that adds live progress has not asked to
     * give up the after-the-fact list.
     */
    @Test
    fun aDelegatingConnectionReportsLiveAndKeepsTheSnapshot() {
        val observed = mutableListOf<CardSessionStatus>()
        val connection = ReportingConnection(NoTransport) { observed.add(it) }
        connection.report(CardSessionStatus.EstablishingSecureChannel)
        connection.report(CardSessionStatus.Running("anOperationTheLibraryHasNeverHeardOf"))

        val expected = listOf(
            CardSessionStatus.EstablishingSecureChannel,
            CardSessionStatus.Running("anOperationTheLibraryHasNeverHeardOf"),
        )
        assertEquals("the live callback saw both, in order", expected, observed)
        assertEquals("and the base's snapshot still holds them", expected, connection.statuses)
    }

    /** The slot is released whether the body returns OR throws. */
    @Test
    fun aFailedOperationDoesNotLeaveTheConnectionUnusable() = runBlocking {
        val connection = DirectCardConnection(NoTransport)
        try {
            connection.withTransport<Unit> { throw IllegalStateException("the host's own error") }
            fail("the body's exception must propagate")
        } catch (expected: IllegalStateException) {
            assertEquals("the host's own error", expected.message)
        }
        assertEquals("reusable", connection.withTransport { "reusable" })
    }

    /**
     * `statuses` hands back a COPY. A reader on another thread must not be able
     * to watch the list mutate underneath them.
     */
    @Test
    fun recordedStatusesAreASnapshotAndNotTheLiveList() {
        val connection = DirectCardConnection(NoTransport)
        connection.report(CardSessionStatus.EstablishingSecureChannel)
        val snapshot = connection.statuses
        connection.report(CardSessionStatus.Running("anOperationTheLibraryHasNeverHeardOf"))
        assertEquals(1, snapshot.size)
        assertEquals(2, connection.statuses.size)
    }

    /** `transcript` owes the same snapshot property. */
    @Test
    fun theTranscriptIsASnapshotAndNotTheLiveList() {
        val recorder = RecordingWrapper(NoTransport)
        recorder.record(TranscriptEntry(byteArrayOf(1), byteArrayOf(2)))
        val snapshot = recorder.transcript
        recorder.record(TranscriptEntry(byteArrayOf(3), byteArrayOf(4)))
        assertEquals(1, snapshot.size)
        assertEquals(2, recorder.transcript.size)
        recorder.reset()
        assertEquals(0, recorder.transcript.size)
    }

    // ── Contention, not just the snapshot property ────────────────────────
    //
    // THE TWO ASSERTIONS ABOVE PIN THE SNAPSHOT AND NOT THE GUARD. `transcript`
    // returning a copy is one obligation; the MUTATION being guarded is the
    // other, and a `mutableListOf` handed a copy on the way out would satisfy
    // the first and lose entries under the second. These drive genuine parallel
    // callers on a real dispatcher, so an unguarded `ArrayList.add` — which
    // loses writes and can throw from inside its own growth — fails them.

    /**
     * EVERY CONCURRENT EXCHANGE IS RECORDED, ONCE.
     *
     * `ArrayList` is not thread-safe in either direction: two concurrent `add`s
     * can write the same slot, and one racing a resize can leave a null in a list
     * declared not to hold one. Both present later, somewhere else, as a
     * transcript that quietly lost an exchange.
     */
    @Test
    fun everyConcurrentExchangeIsRecordedExactlyOnce() = runBlocking {
        repeat(ATTEMPTS) {
            val recorder = RecordingWrapper(ConstantCardTransport({ success() }))
            val commands = (0 until CALLERS).map { index ->
                CommandAPDU(cla = 0, ins = 0, p1 = 0, p2 = 0, data = ByteArray(1) { index.toByte() })
            }
            coroutineScope {
                commands.map { command ->
                    async(Dispatchers.Default) { recorder.transceive(command) }
                }.awaitAll()
            }
            val transcript = recorder.transcript
            assertEquals("no exchange was lost", CALLERS, transcript.size)
            assertEquals(
                "and none was recorded twice",
                CALLERS,
                transcript.map { it.command.toList() }.toSet().size,
            )
        }
    }

    /**
     * **THE REPLAY CURSOR IS CLAIMED AND ADVANCED AS ONE STEP.**
     *
     * The obligation is not "the cursor is a field somebody reads under a lock" —
     * it is that reading it and moving it are ONE step. A cursor read under a
     * lock, released, incremented under the lock again would let two callers
     * claim the same entry and the transcript would then answer more calls than
     * it has entries.
     *
     * The transcript here holds one entry per caller, all identical, so a racy
     * cursor is not caught by a divergence check and has to be caught by
     * COUNTING: exactly as many calls succeed as there are entries, the cursor
     * ends at the end, and the next call is refused.
     */
    @Test
    fun theReplayCursorIsClaimedAndAdvancedAsOneStep() = runBlocking {
        val command = CommandAPDU(cla = 0, ins = 0, p1 = 0, p2 = 0)
        val entry = TranscriptEntry(command.serialize(), success().rawEncoding)

        repeat(ATTEMPTS) {
            val replay = ReplayTransport(List(CALLERS) { entry }, NoTransport.capabilities)
            val outcomes = coroutineScope {
                (0 until CALLERS + OVERRUN).map {
                    async(Dispatchers.Default) {
                        try {
                            replay.transceive(command)
                            true
                        } catch (_: TransportError.NotConnected) {
                            false
                        }
                    }
                }.awaitAll()
            }
            assertEquals("exactly one caller per entry was served", CALLERS, outcomes.count { it })
            assertEquals("and the cursor ended at the end", 0, replay.remaining)
            try {
                replay.transceive(command)
                fail("the transcript answered past its end")
            } catch (expected: TransportError.NotConnected) {
                assertTrue(expected.message.orEmpty().isNotEmpty())
            }
        }
    }

    /**
     * A CONCURRENT `reset` CANNOT TEAR A READ.
     *
     * The recorder's third mutating site. It is guarded like the other two, and
     * what this asserts is the consequence: a reader either sees the entries or
     * sees none, never a list mid-clear.
     */
    @Test
    fun aConcurrentResetLeavesEveryObservedTranscriptWellFormed() = runBlocking {
        val recorder = RecordingWrapper(ConstantCardTransport({ success() }))
        val command = CommandAPDU(cla = 0, ins = 0, p1 = 0, p2 = 0)
        val observed = coroutineScope {
            val writers = (0 until CALLERS).map {
                async(Dispatchers.Default) { recorder.transceive(command) }
            }
            val readers = (0 until CALLERS).map {
                async(Dispatchers.Default) {
                    if (it % 2 == 0) recorder.reset()
                    recorder.transcript
                }
            }
            writers.awaitAll()
            readers.awaitAll()
        }
        assertTrue(
            "every snapshot is a list of whole entries",
            observed.all { snapshot -> snapshot.all { it.command.isNotEmpty() } },
        )
        assertTrue("and none exceeds what was written", observed.all { it.size <= CALLERS })
    }

    // ── The operation context crosses a thread, and what that does NOT mean ──
    //
    // MIRRORS A DEFECT FOUND ON iOS BY THE FIRST HOST EVER WRITTEN AGAINST THIS
    // LIBRARY. There, `OperationContext` did not conform to `Sendable`, so a
    // host that seeded it on the main actor could not put it in its own session
    // object at all — a compile failure with no host-side repair that was not an
    // assertion the library should have made. It is now `Sendable` there, and
    // CHECKED, because every one of its six stored properties is a value type
    // that already conformed.
    //
    // **KOTLIN HAS NO `Sendable`, SO THE QUESTION IS DIFFERENT AND SO IS THE
    // ANSWER.** `EIDReader.run(operationNamed, context, beforeWriting)` is
    // public on both platforms and takes a context the HOST built, so the
    // crossing is just as real here: built on the main thread from a text field,
    // used by an operation on `Dispatchers.IO`. What this platform can promise
    // is narrower than what the twin promises, and the two must not be written
    // in one sentence:
    //
    //   SAFE TO HAND OFF. NEVER SAFE TO SHARE.
    //
    // Handing off is safe because every ordinary hand-off carries a
    // happens-before edge — starting a coroutine, `withContext`, `await`,
    // submitting to an executor, `Thread.start()`/`join()` — and the JMM makes
    // every write before the edge visible after it. Sharing is not safe and no
    // edge fixes it: `storage`, `origins` and `answers` are plain mutable
    // collections and `currentStepAttribution` is a bare `var`, none of them
    // guarded, because the library itself only ever touches one context from one
    // interpreter on one coroutine inside one `withTransport` body.
    //
    // THE RACE THIS BLOCK USED TO DESCRIBE IS CLOSED, AND THE HISTORY IS KEPT
    // BECAUSE IT IS WHY THE SIGNATURES DIVERGE. `run` once took this object by
    // reference and let the interpreter write into it, so a host reading it
    // from another thread while `run` was suspended raced — with no compiler on
    // this platform to say so, where iOS got exclusivity free from `inout`.
    // `run` now takes `snapshot()`, works only on the copy and RETURNS it, so
    // the caller's object is never written and that race cannot be spelled.
    //
    // WHAT REMAINS TRUE IS THE PART THESE TESTS HOLD: the type is still a
    // mutable class, so ONE instance touched by TWO threads at once is still
    // unsafe, and no edge fixes it — that is now a rule about what a host does
    // with its OWN object, not about what the library does with it. Hand off
    // across an edge, never share. See docs/API-NAMES.md §1.1 for the divergence
    // argument, and CeremonyTest for the caller-untouched proof.

    /**
     * BUILT ON ONE THREAD, READ ON ANOTHER, ACROSS AN EXPLICIT EDGE.
     *
     * `Thread.start()`/`join()` rather than a coroutine, deliberately: it is the
     * plainest happens-before edge the JMM defines, so a failure here would be a
     * failure of the type and not of a dispatcher's scheduling. Provenance is
     * asserted on the far side as well as the values — a context whose entries
     * survived the hop while its stamps did not would look correct and defeat
     * every check `ValueProvenance` exists for.
     */
    @Test
    fun anOperationContextBuiltOnOneThreadIsFullyVisibleOnAnother() {
        // NAMED LOCALS RATHER THAN AN INDEXED ARRAY OF RESULTS, and that is not
        // a style choice. `tools/no-card-constants.sh` reads a subscript beside
        // a key-reference word as a key reference bound to a byte, which is
        // exactly the shape it exists to forbid, and it fired on the first
        // draft of this test. The gate was right about the shape and the test
        // was rewritten rather than the rule widened or the line allowlisted.
        var built: OperationContext? = null
        val builder = Thread {
            val context = OperationContext(
                keyType = CardKeyType.rsa,
                values = mapOf(ContextKey.challenge to RuntimeValue.Text("hello")),
            )
            context[ContextKey.pin] = RuntimeValue.Text("secret")
            built = context
        }
        builder.start()
        builder.join()

        var seenChallenge: String? = null
        var seenPin: String? = null
        var seenProvenance: ValueProvenance? = null
        var seenKeyType: CardKeyType? = null
        val reader = Thread {
            val context = built!!
            seenChallenge = context[ContextKey.challenge]?.textValue
            seenPin = context[ContextKey.pin]?.textValue
            seenProvenance = context.provenanceOf(ContextKey.challenge)
            seenKeyType = context.keyType
        }
        reader.start()
        reader.join()

        assertEquals("hello", seenChallenge)
        assertEquals("secret", seenPin)
        assertEquals(ValueProvenance.CallerSupplied(ContextKey.challenge), seenProvenance)
        assertEquals("the caller's choice of key type crossed too", CardKeyType.rsa, seenKeyType)
    }

    /**
     * THE SHAPE A HOST ACTUALLY WRITES: seed it where the text fields are, run
     * the operation on another dispatcher, read the outputs back afterwards.
     *
     * The last assertion is the one that matters and is the one the twin gets
     * for free from value semantics: writes made on the worker are visible to
     * the caller once the suspension point has returned. `withContext` is the
     * edge in both directions.
     *
     * It is a CLASS here and a VALUE on the twin, so the host and the worker
     * hold the SAME object rather than two copies. That difference is recorded
     * rather than papered over — the twin's host keeps its own copy and observes
     * none of the operation's writes, and a host porting between the platforms
     * has to know which of those it is looking at.
     */
    @Test
    fun aContextSeededOnOneDispatcherCarriesItsOutputsBack() = runBlocking {
        val context = OperationContext(
            keyType = CardKeyType.rsa,
            values = mapOf(ContextKey.challenge to RuntimeValue.Text("hello")),
        )

        val seenByTheWorker = withContext(Dispatchers.Default) {
            context[ContextKey.certificate] = RuntimeValue.Bytes(ByteArray(size = 3) { Byte.MAX_VALUE })
            context[ContextKey.challenge]?.textValue
        }

        assertEquals("the worker saw what the caller seeded", "hello", seenByTheWorker)
        assertEquals(
            "and the caller sees what the worker wrote, because the suspension point is the edge",
            3,
            context[ContextKey.certificate]?.bytesValue?.size,
        )
        assertEquals(
            "one object, not two: this platform hands over a reference where the twin hands over a copy",
            ValueProvenance.CallerSupplied(ContextKey.certificate),
            context.provenanceOf(ContextKey.certificate),
        )
    }

    /**
     * A `ByteArray` is mutable and Kotlin will not stop a caller writing into
     * one it handed over. Swift's `[UInt8]` is a value type and gets this for
     * free; this platform has to do it by hand, at every boundary.
     */
    @Test
    fun byteArraysAreCopiedInAndOut() {
        // Built rather than written as a literal: a multi-byte literal in
        // library source is a finding under tools/no-card-constants.sh, and
        // test data has no more right to one than shipped code does.
        val sentinel = Byte.MAX_VALUE
        val vandal = Byte.MIN_VALUE
        val mutable = ByteArray(size = 3) { sentinel }
        val entry = TranscriptEntry(mutable, ByteArray(size = 1))
        mutable[0] = vandal
        assertEquals("the array was copied on the way in", sentinel, entry.command[0])
        entry.command[0] = vandal
        assertEquals("the array was copied on the way out", sentinel, entry.command[0])
    }

    private companion object {
        /** Enough callers to contend on a real dispatcher. */
        const val CALLERS = 64

        /** Repeated, because a race that fires once in ten runs is still a race. */
        const val ATTEMPTS = 25

        /** Callers beyond the transcript, so overrun is observed and not inferred. */
        const val OVERRUN = 8
    }
}
