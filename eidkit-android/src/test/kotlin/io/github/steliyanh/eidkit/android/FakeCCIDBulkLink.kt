/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

/**
 * A USB CCID reader, as a value a JVM test can hold.
 *
 * THIS IS THE POINT OF THE SEAM, AND THE PREDECESSOR IS THE ARGUMENT FOR IT.
 * `CCIDEIDDevice.kt` was twenty-seven kilobytes of protocol with no tests, and
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §9 risk 3 called it the single riskiest
 * file to extract. Below the seam there are now two calls to `bulkTransfer`.
 * Everything else — frames, lengths, sequence numbers, chaining, status bits and
 * every error mapping — is driven from here.
 *
 * The reader can misbehave in each of the ways a real one can, and each one has
 * a test: hand back one byte at a time, hand back nothing at all for ever, fail
 * a transfer in either direction, fail HALFWAY through one, answer a message
 * type nobody asked for, echo the wrong sequence number, answer for the wrong
 * slot, declare a length it does not send, send more than it declared, declare
 * four billion bytes, refuse a command, ask for more time until the sun burns
 * out, and chain a response that never ends.
 */
class FakeCCIDBulkLink(
    /** The most bytes one bulk-IN transfer will deliver. One byte at a time is a real reader. */
    var readChunk: Int = Int.MAX_VALUE,
    /** The most bytes one bulk-OUT transfer will accept. */
    var writeChunk: Int = Int.MAX_VALUE,
) : CCIDBulkLink {

    /** Every complete message the host sent, in order. */
    val commands: MutableList<ByteArray> = mutableListOf()

    /** Set to a negative number to make the next bulk-OUT transfer fail. */
    var writeFailure: Int? = null

    /** Set to a negative number to make the next bulk-IN transfer fail. */
    var readFailure: Int? = null

    /** After this many successful bulk-IN transfers, the device disappears. */
    var readsBeforeTheDeviceDisappears: Int = Int.MAX_VALUE

    /** What the reader answers. `null` means it answers nothing at all. */
    var answering: (ByteArray) -> List<ByteArray> = { listOf(defaultAnswer(it)) }

    private val outgoing = ArrayDeque<Byte>()
    private val incoming = ArrayDeque<ByteArray>()
    private var cursor = 0
    private var completedReads = 0

    override fun write(frame: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int {
        writeFailure?.let { return it }
        val moved = minOf(length, writeChunk)
        for (index in 0 until moved) {
            outgoing.addLast(frame[offset + index])
        }
        drainOutgoing()
        return moved
    }

    /**
     * ONE TRANSFER NEVER CROSSES A MESSAGE BOUNDARY, which is what a bulk
     * endpoint does: a short packet ends the transfer. A fake that handed back a
     * continuous byte stream would let a test read the head of the NEXT message
     * into this one's buffer, and would then be testing something no reader does.
     */
    override fun read(into: ByteArray, offset: Int, length: Int, timeoutMillis: Int): Int {
        readFailure?.let { return it }
        if (completedReads >= readsBeforeTheDeviceDisappears) return DEVICE_GONE
        val head = incoming.firstOrNull() ?: return 0
        val moved = minOf(minOf(length, readChunk), head.size - cursor)
        head.copyInto(into, offset, cursor, cursor + moved)
        cursor += moved
        if (cursor >= head.size) {
            incoming.removeFirst()
            cursor = 0
        }
        if (moved > 0) completedReads++
        return moved
    }

    /** How many complete messages the reader has queued and the host has not taken. */
    val pending: Int get() = incoming.size

    private fun drainOutgoing() {
        while (true) {
            if (outgoing.size < HEADER_LENGTH) return
            val header = ByteArray(HEADER_LENGTH) { outgoing.elementAt(it) }
            val declared = declaredLengthOf(header)
            val total = HEADER_LENGTH + declared
            if (declared < 0 || outgoing.size < total) return
            val message = ByteArray(total) { outgoing.removeFirst() }
            commands += message
            for (answer in answering(message)) {
                incoming.addLast(answer)
            }
        }
    }

    companion object {
        /** spec-cite USB CCID 1.1 §4.1 — every message begins with the same ten bytes. */
        const val HEADER_LENGTH = 10

        /** What Android reports for a transfer that failed, whatever the cause. */
        const val DEVICE_GONE = -1

        private const val BYTE = 0xFF

        private const val WIDTH = 8

        /** A well-formed answer to a transfer block: success, no chaining, a two-byte body. */
        fun defaultAnswer(command: ByteArray): ByteArray = ccidMessage(
            type = CCIDFrame.RDR_TO_PC_DATA_BLOCK,
            slot = command.slotOf(),
            sequence = command.sequenceOf(),
            body = ByteArray(2),
        )

        /**
         * A CCID message laid out BY HAND from the clause text.
         *
         * IT IS DELIBERATELY NOT `CCIDFrame.message`. A symmetric-agreement test
         * is blind to a shared defect: checking the encoder against itself would
         * agree with any consistent mistake. This is the independent oracle, and
         * `CCIDFrameTest` asserts the two produce the same bytes.
         *
         * spec-cite USB CCID 1.1 §4.1 — bMessageType, dwLength little-endian over
         * four bytes, bSlot, bSeq, and three type-specific bytes.
         *
         * @param declaredLength what the header CLAIMS, which a hostile reader is
         *   allowed to disagree with the body about.
         */
        fun ccidMessage(
            type: Int,
            sequence: Int,
            slot: Int = 0,
            byte7: Int = 0,
            byte8: Int = 0,
            byte9: Int = 0,
            body: ByteArray = ByteArray(0),
            declaredLength: Long = body.size.toLong(),
        ): ByteArray {
            val out = ByteArray(HEADER_LENGTH + body.size)
            out[0] = type.toByte()
            out[1] = (declaredLength and BYTE.toLong()).toByte()
            out[2] = ((declaredLength shr WIDTH) and BYTE.toLong()).toByte()
            out[3] = ((declaredLength shr (WIDTH * 2)) and BYTE.toLong()).toByte()
            out[4] = ((declaredLength shr (WIDTH * 3)) and BYTE.toLong()).toByte()
            out[5] = slot.toByte()
            out[6] = sequence.toByte()
            out[7] = byte7.toByte()
            out[8] = byte8.toByte()
            out[9] = byte9.toByte()
            body.copyInto(out, HEADER_LENGTH)
            return out
        }

        /** An answer the reader gives, with its two status fields written separately. */
        fun answer(
            sequence: Int,
            slot: Int = 0,
            iccStatus: Int = 0,
            commandStatus: Int = 0,
            error: Int = 0,
            chain: Int = CCIDFrame.CHAIN_BEGINS_AND_ENDS,
            body: ByteArray = ByteArray(2),
            type: Int = CCIDFrame.RDR_TO_PC_DATA_BLOCK,
            declaredLength: Long = body.size.toLong(),
        ): ByteArray = ccidMessage(
            type = type,
            sequence = sequence,
            slot = slot,
            // spec-cite USB CCID 1.1 §6.2.6 — bStatus carries bmICCStatus in bits
            // one and zero and bmCommandStatus in bits seven and six.
            byte7 = iccStatus or (commandStatus shl STATUS_SHIFT),
            byte8 = error,
            byte9 = chain,
            body = body,
            declaredLength = declaredLength,
        )

        private const val STATUS_SHIFT = 6

        fun ByteArray.messageTypeOf(): Int = this[0].toInt() and BYTE

        fun ByteArray.slotOf(): Int = this[5].toInt() and BYTE

        fun ByteArray.sequenceOf(): Int = this[6].toInt() and BYTE

        fun ByteArray.byte7Of(): Int = this[7].toInt() and BYTE

        fun ByteArray.levelOf(): Int = (this[8].toInt() and BYTE) or ((this[9].toInt() and BYTE) shl WIDTH)

        fun ByteArray.bodyOf(): ByteArray = copyOfRange(HEADER_LENGTH, size)

        fun declaredLengthOf(header: ByteArray): Int {
            var value = 0L
            for (index in 0 until 4) {
                value = value or ((header[1 + index].toLong() and BYTE.toLong()) shl (index * WIDTH))
            }
            return if (value > Int.MAX_VALUE) -1 else value.toInt()
        }
    }
}
