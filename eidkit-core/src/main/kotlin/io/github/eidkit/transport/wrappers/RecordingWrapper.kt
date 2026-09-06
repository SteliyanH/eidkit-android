/*
 * SPDX-License-Identifier: MIT
 */
package io.github.eidkit.transport.wrappers

import io.github.eidkit.transport.CardTransport
import io.github.eidkit.transport.CardTransportCapabilities
import io.github.eidkit.transport.CardTransportWrapper
import io.github.eidkit.transport.CommandAPDU
import io.github.eidkit.transport.ResponseAPDU
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * One recorded exchange: the command bytes, and the response bytes.
 *
 * NO TRANSCRIPT CAPTURED FROM A REAL CARD MAY BE COMMITTED TO THIS REPOSITORY.
 * A golden transcript encodes exactly the file identifiers, command headers and
 * key references the constants gate forbids. Public fixtures are synthesised;
 * real recordings stay in the private application repositories
 * (war-council.yaml).
 */
public class TranscriptEntry(command: ByteArray, response: ByteArray) {
    private val commandStorage: ByteArray = command.copyOf()
    private val responseStorage: ByteArray = response.copyOf()

    public val command: ByteArray get() = commandStorage.copyOf()
    public val response: ByteArray get() = responseStorage.copyOf()

    override fun equals(other: Any?): Boolean = other is TranscriptEntry &&
        commandStorage.contentEquals(other.commandStorage) &&
        responseStorage.contentEquals(other.responseStorage)

    override fun hashCode(): Int = 31 * commandStorage.contentHashCode() + responseStorage.contentHashCode()
}

/**
 * Records every exchange that passes through it.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1). This is one of the two wrappers with
 * real mutable state, and it owes two properties, both of which are IMPLEMENTED
 * HERE rather than deferred, because they are the contract and not the
 * behaviour:
 *
 *  1. the mutation is guarded;
 *  2. [transcript] hands back a COPY rather than the live list, so a reader on
 *     another thread cannot watch it mutate underneath them.
 *
 * The iOS twin owes and holds exactly the same two.
 */
public class RecordingWrapper(override val base: CardTransport) : CardTransportWrapper {

    private val lock = ReentrantLock()
    private val entries = mutableListOf<TranscriptEntry>()

    /** A snapshot, oldest first. Never the live list. */
    public val transcript: List<TranscriptEntry>
        get() = lock.withLock { entries.toList() }

    public fun reset(): Unit = lock.withLock { entries.clear() }

    /** Appends under the lock. Called by [transceive] once the exchange returns. */
    internal fun record(entry: TranscriptEntry): Unit = lock.withLock { entries.add(entry) }

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 2 — recording lands with the APDU codec that produces the bytes it records")
}

/**
 * Replays a recorded transcript. The test substitute for a card.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1). The second wrapper-shaped type with
 * real mutable state — a replay cursor — and the requirements are precise:
 * the cursor is CLAIMED AND ADVANCED AS ONE STEP, and it still advances BEFORE
 * the transcript-divergence check, so a diverging replay stops in the same place
 * it always did. The iOS twin holds the same two properties.
 */
public class ReplayTransport(transcript: List<TranscriptEntry>, override val capabilities: CardTransportCapabilities) :
    CardTransport {

    private val entries: List<TranscriptEntry> = transcript.toList()
    private val lock = ReentrantLock()
    private var cursor = 0

    /** Claims and advances in one step, under the lock. */
    internal fun claimNext(): TranscriptEntry? = lock.withLock {
        entries.getOrNull(cursor)?.also { cursor += 1 }
    }

    public val remaining: Int get() = lock.withLock { entries.size - cursor }

    override suspend fun transceive(command: CommandAPDU): ResponseAPDU =
        TODO("Wave 2 — replay lands with the APDU codec it compares bytes with")
}
