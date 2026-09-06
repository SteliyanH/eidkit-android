/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit

import io.github.eidkit.core.TransportError
import io.github.eidkit.session.CardSessionStatus
import io.github.eidkit.session.DirectCardConnection
import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportCapabilities
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU
import io.github.eidkit.transport.wrappers.RecordingWrapper
import io.github.eidkit.transport.wrappers.TranscriptEntry
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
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
}
