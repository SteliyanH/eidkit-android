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
 * ## IT SITS ABOVE SECURE MESSAGING, AND SO IT SEES THE CREDENTIALS IN THE CLEAR
 *
 * That position is deliberate — recording below secure messaging captures
 * ciphertext keyed to one ephemeral PACE session, which replays to nothing — and
 * it is also what makes this dangerous. At this layer a password in a data field
 * is plaintext, so every recorded run would put it into a public value a host
 * could print, serialise or upload; a transcript is a debugging artefact and gets
 * treated as one, right up to the moment it contains a password.
 *
 * **The data field of a command that carries a credential is BLANKED before the
 * entry is built.** The header, the parameters and the LENGTH survive, so the
 * transcript still shows what happened and how much of it there was; the octets
 * are replaced with zeros. The length is kept on purpose: it is already visible
 * as Lc, it is what makes the transcript structurally faithful, and hiding it
 * would mean hiding the exchange.
 *
 * ## HOW IT KNOWS — PROVENANCE, AND IT USED TO BE A DENYLIST
 *
 * THIS WAS A SET OF THREE INSTRUCTION BYTES, AND A DENYLIST IS THE SHAPE THIS
 * PROJECT'S LAW FORBIDS. It named VERIFY, CHANGE REFERENCE DATA and RESET RETRY
 * COUNTER, and it was wrong in both directions:
 *
 *  * IT MISSED WHAT THE PROFILE CAN DO. A profile may put `${'$'}pin` into the
 *    data field of a `pso`, an `mse` or a `generalAuthenticate` step. Every one
 *    of those is a different instruction, none was on the list, and the PIN was
 *    recorded verbatim. The library was deciding what a command CONTAINS from
 *    what a command IS — the same mistake, in a third place, as deciding what an
 *    operation does from what it is named.
 *  * IT MISSED WHAT THE STANDARD DOES. ISO 7816-4 gives VERIFY a second
 *    instruction byte, for the form that supplies the data field differently, and
 *    the list named only one of the two. A denylist catches the cases somebody
 *    thought of.
 *  * AND IT OVER-REDACTED. Any command sharing an instruction byte with the list
 *    had its body blanked whether or not it carried a password, so a transcript
 *    lost exchanges for no gain.
 *
 * It now redacts by PROVENANCE. The layers that KNOW a value is a credential say
 * so — `CardSession.verify` and `CardSession.changeReferenceData` know it by
 * CONSTRUCTION, because the argument they are handed IS the verification data and
 * IS the reference data; `StepInterpreter` knows it because the value came out of
 * the operation context under a credential's name. Each calls [redactValue], and
 * any command whose data field CARRIES one of those octet strings is blanked,
 * whatever its instruction byte is.
 *
 * **Strictly stronger, and the direction that fails safe.** A credential this
 * recorder has not been told about is recorded — but the three paths that put one
 * on the wire all tell it, and none can be reached without going through a method
 * that does. A false positive costs a blanked entry, which is safe; a false
 * negative costs a password, which is not.
 *
 * ## WHAT IT COSTS, SAID PLAINLY
 *
 * This object now HOLDS the credential octets for the life of the session, in
 * order to recognise them. That is a real cost and it is bounded: the same octets
 * are already resident in the `OperationContext` and in the very [CommandAPDU]
 * about to be sent, so no new lifetime is created, the set is session-scoped,
 * [reset] clears it with the transcript, and nothing on this type ever hands it
 * back. The alternative — threading a provenance flag down through every
 * command-building method — was rejected because a flag is a thing a new call
 * site can forget, and forgetting is the failure this change exists to remove.
 *
 * A REDACTED ENTRY DOES NOT REPLAY, and cannot. [ReplayTransport] compares the
 * serialised command it is given against the one recorded, and a blanked PIN is
 * not the PIN the card was sent. That is the correct outcome: a transcript
 * containing a credential is one this repository forbids committing anyway.
 *
 * ## THREAD SAFETY (docs/API-NAMES.md §1.1)
 *
 * This is one of the two wrappers with real mutable state, and it owes two
 * properties, both IMPLEMENTED HERE rather than deferred, because they are the
 * contract and not the behaviour:
 *
 *  1. the mutation is guarded — and that now covers the credential set as well as
 *     the entries, both under the same [lock];
 *  2. [transcript] hands back a COPY rather than the live list, so a reader on
 *     another thread cannot watch it mutate underneath them.
 *
 * The iOS twin owes and holds exactly the same two.
 */
public class RecordingWrapper(override val base: CardTransport) : CardTransportWrapper {

    private val lock = ReentrantLock()
    private val entries = mutableListOf<TranscriptEntry>()

    /**
     * The octet strings this recorder must never write down.
     *
     * Registered by the layers that know a value's PROVENANCE, never inferred
     * from a command. See the note above on why this replaced an instruction
     * denylist and what holding these costs.
     */
    private val credentials = mutableListOf<ByteArray>()

    /** A snapshot, oldest first. Never the live list. */
    public val transcript: List<TranscriptEntry>
        get() = lock.withLock { entries.toList() }

    /**
     * Clears the transcript AND the credentials it was told about.
     *
     * Both, and not just the transcript: the set exists to protect the entries, so
     * a recorder holding credentials for a transcript that no longer exists is
     * carrying a cost with nothing left to buy.
     */
    public fun reset(): Unit = lock.withLock {
        entries.clear()
        credentials.clear()
    }

    /**
     * Tells this recorder that [value] is a credential, so any command whose data
     * field carries it is blanked in the transcript.
     *
     * CALLED BY THE LAYER THAT KNOWS, AND ONLY BY IT. `CardSession.verify` and
     * `CardSession.changeReferenceData` know by construction; `StepInterpreter`
     * knows because the value came out of the context under a credential's name. A
     * host that reaches a `CardSession` command directly and puts a password
     * somewhere this library did not expect can call it too — that is the seam for
     * the case the library cannot see.
     *
     * COPIED IN. A `ByteArray` is a reference the caller still holds, and this one
     * carries a secret this object must be able to recognise later.
     *
     * An empty value is ignored: it is carried by every command, so registering
     * one would blank the whole transcript and say nothing.
     */
    public fun redactValue(value: ByteArray) {
        if (value.isEmpty()) return
        lock.withLock {
            if (credentials.none { it.contentEquals(value) }) {
                credentials.add(value.copyOf())
            }
        }
    }

    /** Appends under the lock. Called by [transceive] once the exchange returns. */
    internal fun record(entry: TranscriptEntry): Unit = lock.withLock { entries.add(entry) }

    /**
     * The command as it will be RECORDED — identical to the one sent, unless its
     * data field carries a registered credential, in which case it is zeroed.
     *
     * Rebuilt field-wise rather than patched in place. A command that arrived
     * pre-encoded carries its own bytes and `serialize()` returns them verbatim,
     * so blanking anything in the parsed view alone would record the password
     * regardless; going back through the field-wise constructor is what makes the
     * redaction hold for both shapes.
     */
    internal fun redacted(command: CommandAPDU): CommandAPDU {
        val body = command.data ?: return command
        if (body.isEmpty()) return command
        val secrets = lock.withLock { credentials.toList() }
        if (secrets.none { carries(body, it) }) return command
        return CommandAPDU(command.cla, command.ins, command.p1, command.p2, ByteArray(body.size), command.le)
    }

    /**
     * Records the exchange AFTER it succeeds.
     *
     * A failed exchange is not recorded, and that is the definition of a
     * transcript rather than an oversight: a transcript is what [ReplayTransport]
     * replays, and an entry with no response is one it could not answer. The
     * failure propagates unchanged.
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
         * Whether [data] contains [secret] anywhere in it.
         *
         * CONTAINS, NOT EQUALS, and that is the whole reason this works where the
         * instruction list did not. A profile is free to wrap a credential in a
         * template, prefix it, or pad it, and the resulting data field is not
         * equal to the password but still carries it.
         */
        fun carries(data: ByteArray, secret: ByteArray): Boolean {
            if (secret.isEmpty() || data.size < secret.size) return false
            for (start in 0..data.size - secret.size) {
                if (data.regionMatches(start, secret)) return true
            }
            return false
        }

        private fun ByteArray.regionMatches(start: Int, other: ByteArray): Boolean {
            for (index in other.indices) {
                if (this[start + index] != other[index]) return false
            }
            return true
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
