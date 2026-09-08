/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport.wrappers

import io.github.steliyanh.eidkit.core.TransportError
import io.github.steliyanh.eidkit.transport.CardTransport
import io.github.steliyanh.eidkit.transport.CardTransportCapabilities
import io.github.steliyanh.eidkit.transport.CardTransportWrapper
import io.github.steliyanh.eidkit.transport.CommandAPDU
import io.github.steliyanh.eidkit.transport.ResponseAPDU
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
 * ## IT SITS ABOVE SECURE MESSAGING, AND SO IT SAW THE CREDENTIALS IN THE CLEAR
 *
 * That position is deliberate — recording below secure messaging captures
 * ciphertext keyed to one ephemeral PACE session, which replays to nothing — and
 * it is also what made this dangerous. VERIFY carries the PIN in its data field
 * and CHANGE REFERENCE DATA carries the NEW PIN in its. At this layer both are
 * plaintext, so every recorded run put them into a public value a host could
 * print, serialise or upload; a transcript is a debugging artefact and gets
 * treated as one, right up to the moment it contains a password.
 *
 * **The data field of a credential-bearing instruction is BLANKED before the
 * entry is built.** The header, the parameters and the LENGTH survive, so the
 * transcript still shows what happened and how much of it there was; the octets
 * are replaced with zeros. The length is kept on purpose: it is already visible
 * as Lc, it is what makes the transcript structurally faithful, and hiding it
 * would mean hiding the exchange.
 *
 * A REDACTED ENTRY DOES NOT REPLAY, and cannot. [ReplayTransport] compares the
 * serialised command it is given against the one recorded, and a blanked PIN is
 * not the PIN the card was sent. That is the correct outcome: a transcript
 * containing a credential is one this repository forbids committing anyway.
 *
 * ## THREAD SAFETY (docs/API-NAMES.md §1.1)
 *
 * This is one of the two wrappers with real mutable state, and it owes two
 * properties, both of which are IMPLEMENTED HERE rather than deferred, because
 * they are the contract and not the behaviour:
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

    /**
     * Records the exchange AFTER it succeeds.
     *
     * A failed exchange is not recorded, and that is the definition of a
     * transcript rather than an oversight: a transcript is what
     * [ReplayTransport] replays, and an entry with no response is one it could
     * not answer. The failure propagates unchanged.
     *
     * THE BYTES ARE SERIALISED BEFORE THE LOCK IS TAKEN. [CommandAPDU.serialize]
     * can throw, and a throwing call under a lock is a thing to avoid when it
     * costs nothing to avoid it.
     *
     * THE CARD IS SENT THE REAL COMMAND. Only the recorded copy is redacted, and
     * it is built from the original rather than replacing it.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        val response = base.transceive(command)
        val entry = TranscriptEntry(redacted(command).serialize(), response.rawEncoding)
        record(entry)
        return response
    }

    private companion object {

        /**
         * The instructions whose data field IS a credential.
         *
         * spec-cite ISO/IEC 7816-4 11.5.6 VERIFY — the data field is the
         * verification data, which for a password-protected card is the password.
         */
        const val VERIFY = 0x20

        /**
         * spec-cite ISO/IEC 7816-8 5.4 CHANGE REFERENCE DATA — the data field is
         * the reference data being stored, which is the new password.
         */
        const val CHANGE_REFERENCE_DATA = 0x24

        /**
         * spec-cite ISO/IEC 7816-8 5.5 RESET RETRY COUNTER — the data field
         * carries the resetting code and, in the form that sets one, the new
         * reference data.
         *
         * LISTED THOUGH THIS LIBRARY NEVER EMITS IT. The step vocabulary has no
         * spelling for it, but a host may register a native operation that
         * reaches `CardSession` directly, and "which instructions carry a
         * password" is a fact about ISO 7816 rather than about this library's
         * step kinds.
         */
        const val RESET_RETRY_COUNTER = 0x2C

        /** The three above, as the set [redacted] consults. */
        val CREDENTIAL_BEARING_INSTRUCTIONS = setOf(VERIFY, CHANGE_REFERENCE_DATA, RESET_RETRY_COUNTER)

        /**
         * The command as it will be RECORDED — identical to the one sent, unless
         * it carries a credential, in which case the data field is zeroed.
         *
         * Rebuilt field-wise rather than patched in place. A command that arrived
         * pre-encoded carries its own bytes and `serialize()` returns them
         * verbatim, so blanking anything in the parsed view alone would record
         * the password regardless; going back through the field-wise constructor
         * is what makes the redaction hold for both shapes.
         */
        fun redacted(command: CommandAPDU): CommandAPDU {
            val instruction = command.ins.toInt() and 0xFF
            if (instruction !in CREDENTIAL_BEARING_INSTRUCTIONS) {
                return command
            }
            val body = command.data ?: return command
            return CommandAPDU(command.cla, command.ins, command.p1, command.p2, ByteArray(body.size), command.le)
        }
    }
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

    /**
     * Claims the next entry and advances the cursor, under the lock, as ONE
     * step. The index is claimed with the entry rather than read back
     * afterwards, because reading it back would be a second lock acquisition
     * and a second answer.
     */
    internal fun claimNext(): IndexedValue<TranscriptEntry>? = lock.withLock {
        entries.getOrNull(cursor)?.let { IndexedValue(cursor, it) }?.also { cursor += 1 }
    }

    public val remaining: Int get() = lock.withLock { entries.size - cursor }

    /**
     * Answers from the transcript, and refuses to answer anything else.
     *
     * THE CURSOR ADVANCES BEFORE THE DIVERGENCE CHECK, deliberately and exactly
     * as the twin does. A replay that has diverged is over; leaving the cursor
     * where it was would let a caller retry the same position forever and would
     * make a diverging test hang instead of fail.
     *
     * @throws io.github.steliyanh.eidkit.core.TransportError.NotConnected when the
     *   transcript is exhausted — the closest thing a recording has to a card
     *   that is no longer there.
     * @throws io.github.steliyanh.eidkit.core.TransportError.MalformedCommand when the
     *   command does not match the one recorded at this position.
     */
    override suspend fun transceive(command: CommandAPDU): ResponseAPDU {
        val claimed = claimNext() ?: throw TransportError.NotConnected
        val encoded = command.serialize()
        if (!encoded.contentEquals(claimed.value.command)) {
            throw TransportError.MalformedCommand("transcript divergence at exchange ${claimed.index}")
        }
        return ResponseAPDU.fromRawEncoding(claimed.value.response)
    }
}
