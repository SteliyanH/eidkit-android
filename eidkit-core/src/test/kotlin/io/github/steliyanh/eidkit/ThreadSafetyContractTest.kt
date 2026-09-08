/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit

import io.github.steliyanh.eidkit.core.TransportError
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
