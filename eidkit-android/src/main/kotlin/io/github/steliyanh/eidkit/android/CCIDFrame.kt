/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.android

import io.github.steliyanh.eidkit.core.TransportError

/**
 * THE USB CCID WIRE FORMAT, AS PURE BYTE WORK.
 *
 * `EIDREADER_LIBRARY_ARCHITECTURE.md` §9 risk 3 names the predecessor's
 * `CCIDEIDDevice.kt` — twenty-seven kilobytes, the largest file in its module,
 * and no tests — as the single riskiest file to extract. Almost none of it
 * needed a device. Message headers, little-endian lengths, sequence numbers,
 * slot and command status bits and chained blocks are arithmetic over a byte
 * string, and arithmetic that nothing executes is where defects live.
 *
 * So all of it is here, above [CCIDBulkLink], with no Android import and no
 * state. What is left below the seam is two calls to `bulkTransfer`.
 *
 * ## EVERY CONSTANT IN THIS FILE NAMES ITS CLAUSE
 *
 * war-council.yaml admits a value published in a specification and forbids one
 * that exists because somebody reverse-engineered an applet. Everything here is
 * the first kind: it comes from the USB Device Class Specification for
 * Integrated Circuit(s) Cards Interface Devices, revision 1.1, and it describes
 * a READER rather than a card. There is no card knowledge in this file, in any
 * spelling, and there must never be: a CCID reader does not know what card is in
 * it and neither does this code.
 *
 * ## HOSTILE INPUT IS THE POINT
 *
 * These bytes arrive from hardware this library does not control, over a bus
 * anyone can plug anything into. Nothing here indexes an array without checking
 * its length, nothing sizes an allocation from a device-supplied number, and
 * nothing raises anything but a [TransportError].
 */
internal object CCIDFrame {

    /**
     * Every CCID message begins with the same ten bytes: the message type, a
     * four-byte length, the slot, the sequence number, and three bytes whose
     * meaning depends on the type.
     *
     * spec-cite USB CCID 1.1 §4.1 — the bulk-OUT and bulk-IN message headers.
     */
    const val HEADER_LENGTH = 10

    /** spec-cite USB CCID 1.1 §6.1.1 — PC_to_RDR_IccPowerOn. */
    const val PC_TO_RDR_ICC_POWER_ON = 0x62

    /** spec-cite USB CCID 1.1 §6.1.2 — PC_to_RDR_IccPowerOff. */
    const val PC_TO_RDR_ICC_POWER_OFF = 0x63

    /** spec-cite USB CCID 1.1 §6.1.4 — PC_to_RDR_XfrBlock. */
    const val PC_TO_RDR_XFR_BLOCK = 0x6F

    /** spec-cite USB CCID 1.1 §6.2.1 — RDR_to_PC_DataBlock. */
    const val RDR_TO_PC_DATA_BLOCK = 0x80

    /** spec-cite USB CCID 1.1 §6.2.2 — RDR_to_PC_SlotStatus. */
    const val RDR_TO_PC_SLOT_STATUS = 0x81

    /**
     * Automatic voltage selection: let the reader pick the class the card
     * supports rather than this library guessing at one.
     *
     * spec-cite USB CCID 1.1 §6.1.1, bPowerSelect.
     */
    const val AUTOMATIC_VOLTAGE = 0x00

    /**
     * wLevelParameter, the outgoing half of extended-APDU chaining.
     *
     * spec-cite USB CCID 1.1 §6.1.4 — the command begins and ends here.
     */
    const val LEVEL_BEGINS_AND_ENDS = 0x0000

    /** spec-cite USB CCID 1.1 §6.1.4 — the command begins here and continues. */
    const val LEVEL_BEGINS_AND_CONTINUES = 0x0001

    /** spec-cite USB CCID 1.1 §6.1.4 — the command ends here. */
    const val LEVEL_ENDS = 0x0002

    /** spec-cite USB CCID 1.1 §6.1.4 — the command continues, neither first nor last. */
    const val LEVEL_CONTINUES = 0x0003

    /** spec-cite USB CCID 1.1 §6.1.4 — empty body, asking for the rest of a response. */
    const val LEVEL_CONTINUE_RESPONSE = 0x0010

    /**
     * bChainParameter, the incoming half.
     *
     * spec-cite USB CCID 1.1 §6.2.1 — the response begins and ends here.
     */
    const val CHAIN_BEGINS_AND_ENDS = 0x00

    /** spec-cite USB CCID 1.1 §6.2.1 — the response begins here and continues. */
    const val CHAIN_BEGINS_AND_CONTINUES = 0x01

    /** spec-cite USB CCID 1.1 §6.2.1 — the response ends here. */
    const val CHAIN_ENDS = 0x02

    /** spec-cite USB CCID 1.1 §6.2.1 — the response continues, neither first nor last. */
    const val CHAIN_CONTINUES = 0x03

    /** spec-cite USB CCID 1.1 §6.2.1 — empty body; the reader wants the rest of the command. */
    const val CHAIN_CONTINUE_COMMAND = 0x10

    /**
     * The card did not answer the reader.
     *
     * spec-cite USB CCID 1.1 §6.2.6, bError — ICC_MUTE. It is the ONE error code
     * this library reads, because it is the one that means something a caller can
     * act on: the link is gone rather than confused. Every other code is reported
     * as a communication failure and written to the log by number, which keeps
     * the list of specification values in this file short enough to check.
     */
    const val ERROR_ICC_MUTE = 0xFE

    /** spec-cite USB CCID 1.1 §6.2.6, bStatus — bmICCStatus is bits one and zero. */
    private const val ICC_STATUS_MASK = 0x03

    /** spec-cite USB CCID 1.1 §6.2.6, bStatus — bmCommandStatus is bits seven and six. */
    private const val COMMAND_STATUS_SHIFT = 6

    private const val COMMAND_STATUS_MASK = 0x03

    private const val BYTE_MASK = 0xFF

    /**
     * WHERE EACH FIELD SITS IN THE HEADER. These are POSITIONS in a structure and
     * not values: they are the same ten offsets for every message any CCID reader
     * ever sends or receives, and they say nothing about any card.
     *
     * spec-cite USB CCID 1.1 §4.1 — bMessageType, dwLength over four bytes,
     * bSlot, bSeq, and three bytes whose meaning depends on the message type.
     */
    private const val OFFSET_MESSAGE_TYPE = 0
    private const val OFFSET_LENGTH = 1
    private const val OFFSET_SLOT = 5
    private const val OFFSET_SEQUENCE = 6

    /**
     * The three type-specific bytes, and the width of the length field.
     *
     * spec-cite USB CCID 1.1 §6.1.4 and §6.2.1 — bBWI and wLevelParameter going
     * out, bStatus, bError and bChainParameter coming back. Positions, not
     * values.
     */
    private const val OFFSET_STATUS = 7
    private const val OFFSET_ERROR = 8
    private const val OFFSET_CHAIN = 9
    private const val LENGTH_WIDTH = 4

    /**
     * Builds one bulk-OUT message.
     *
     * ONE BUILDER FOR ALL THREE MESSAGE TYPES, because they differ only in the
     * three bytes after the sequence number: bPowerSelect for a power-on, two
     * reserved bytes for a power-off, and bBWI plus wLevelParameter for a
     * transfer. Giving each its own function would have been three chances to
     * get the same ten-byte header wrong.
     *
     * @param specific the byte at offset seven — bPowerSelect, bBWI, or reserved.
     * @param level the little-endian word at offsets eight and nine —
     *   wLevelParameter, or reserved.
     * @param source the body. It is COPIED into the frame and never retained.
     */
    fun message(
        messageType: Int,
        slot: Int,
        sequence: Int,
        specific: Int,
        level: Int,
        source: ByteArray = EMPTY,
        offset: Int = 0,
        length: Int = source.size,
    ): ByteArray {
        require(offset >= 0 && length >= 0 && offset + length <= source.size) {
            "a body of $length bytes at $offset does not fit a source of ${source.size}"
        }
        val frame = ByteArray(HEADER_LENGTH + length)
        frame[OFFSET_MESSAGE_TYPE] = messageType.toByte()
        // dwLength is four bytes, least significant first.
        // spec-cite USB CCID 1.1 §4.1 — the message header's length field.
        for (index in 0 until LENGTH_WIDTH) {
            frame[OFFSET_LENGTH + index] = ((length ushr (index * Byte.SIZE_BITS)) and BYTE_MASK).toByte()
        }
        frame[OFFSET_SLOT] = slot.toByte()
        frame[OFFSET_SEQUENCE] = sequence.toByte()
        frame[OFFSET_STATUS] = specific.toByte()
        // wLevelParameter is two bytes, least significant first.
        frame[OFFSET_ERROR] = (level and BYTE_MASK).toByte()
        frame[OFFSET_CHAIN] = ((level ushr Byte.SIZE_BITS) and BYTE_MASK).toByte()
        source.copyInto(frame, HEADER_LENGTH, offset, offset + length)
        return frame
    }

    /**
     * The body length a header declares, as a value that cannot be negative.
     *
     * dwLength IS AN UNSIGNED THIRTY-TWO-BIT NUMBER AND `Int` IS NOT. A reader
     * that declares four billion bytes would come back as a negative `Int`, and a
     * negative length reaching an allocation or a `copyOfRange` is the crash this
     * function exists to make impossible. It is read into a `Long`, so the caller
     * compares it against its own ceiling and never against a wrapped value.
     *
     * @throws TransportError.TruncatedResponse if there is no header to read.
     */
    fun declaredDataLength(frame: ByteArray, available: Int): Long {
        if (available < HEADER_LENGTH || frame.size < HEADER_LENGTH) {
            throw TransportError.TruncatedResponse(maxOf(available, 0))
        }
        var value = 0L
        for (index in 0 until LENGTH_WIDTH) {
            value =
                value or ((frame[OFFSET_LENGTH + index].toLong() and BYTE_MASK.toLong()) shl (index * Byte.SIZE_BITS))
        }
        return value
    }

    /**
     * Splits a complete bulk-IN message into its fields.
     *
     * @param available how many bytes of [frame] actually arrived. The array is
     *   the read buffer and is normally LONGER than the message; anything past
     *   [available] is whatever the previous exchange left there and is never
     *   read.
     * @throws TransportError.TruncatedResponse if the header is incomplete, or if
     *   the body the header declares did not arrive.
     */
    fun parse(frame: ByteArray, available: Int): CCIDResponse {
        val declared = declaredDataLength(frame, available)
        val total = declared + HEADER_LENGTH
        if (total > available || total > frame.size) {
            throw TransportError.TruncatedResponse(maxOf(available, 0))
        }
        val body = declared.toInt()
        return CCIDResponse(
            messageType = frame[OFFSET_MESSAGE_TYPE].toInt() and BYTE_MASK,
            slot = frame[OFFSET_SLOT].toInt() and BYTE_MASK,
            sequence = frame[OFFSET_SEQUENCE].toInt() and BYTE_MASK,
            status = frame[OFFSET_STATUS].toInt() and BYTE_MASK,
            error = frame[OFFSET_ERROR].toInt() and BYTE_MASK,
            chainParameter = frame[OFFSET_CHAIN].toInt() and BYTE_MASK,
            data = frame.copyOfRange(HEADER_LENGTH, HEADER_LENGTH + body),
        )
    }

    /** spec-cite USB CCID 1.1 §6.2.6 — bmICCStatus, the low two bits of bStatus. */
    fun iccStatusOf(status: Int): CCIDICCStatus = when (status and ICC_STATUS_MASK) {
        0 -> CCIDICCStatus.active
        1 -> CCIDICCStatus.inactive
        2 -> CCIDICCStatus.absent
        else -> CCIDICCStatus.reserved
    }

    /** spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus, the high two bits of bStatus. */
    fun commandStatusOf(status: Int): CCIDCommandStatus =
        when ((status ushr COMMAND_STATUS_SHIFT) and COMMAND_STATUS_MASK) {
            0 -> CCIDCommandStatus.succeeded
            1 -> CCIDCommandStatus.failed
            2 -> CCIDCommandStatus.timeExtensionRequested
            else -> CCIDCommandStatus.reserved
        }

    /** A shared empty body. It is never written to and never handed out. */
    val EMPTY: ByteArray = ByteArray(0)
}

/**
 * Whether the reader has a card, and whether it is powered.
 *
 * spec-cite USB CCID 1.1 §6.2.6 — bmICCStatus.
 *
 * **THE PREDECESSOR READ THE WRONG TWO BITS, AND THIS IS THE FIX.**
 * `CCIDEIDDevice.validateResponse` masked bStatus with the HIGH two bits and
 * called the result a slot status, so it read bmCommandStatus and named it
 * bmICCStatus. Its "Missing" was a time-extension request and its "Inactive" was
 * a failed command. It then looped on "Missing" and called the loop a reader
 * quirk during the key-agreement ceremony — which is why it worked: a reader
 * asking for more time is exactly what should be waited on. A correct reading
 * needs both fields, and this library keeps them apart.
 */
internal enum class CCIDICCStatus { active, inactive, absent, reserved }

/**
 * Whether the reader carried the command out.
 *
 * spec-cite USB CCID 1.1 §6.2.6 — bmCommandStatus. [timeExtensionRequested] is
 * not a failure: the reader is saying it needs longer and will answer again with
 * the same sequence number.
 */
internal enum class CCIDCommandStatus { succeeded, failed, timeExtensionRequested, reserved }

/**
 * One parsed bulk-IN message.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1): safe to publish. Every property is a
 * `val` of a primitive or an enum, and [data] is copied in and copied out —
 * `ByteArray` is mutable where Swift's `[UInt8]` is a value type, and the array
 * this is parsed out of is a read buffer the next exchange will overwrite.
 */
internal class CCIDResponse(
    val messageType: Int,
    val slot: Int,
    val sequence: Int,
    val status: Int,
    val error: Int,
    val chainParameter: Int,
    data: ByteArray,
) {
    private val body: ByteArray = data.copyOf()

    val data: ByteArray get() = body.copyOf()

    val dataLength: Int get() = body.size

    val iccStatus: CCIDICCStatus get() = CCIDFrame.iccStatusOf(status)

    val commandStatus: CCIDCommandStatus get() = CCIDFrame.commandStatusOf(status)

    /** Appends this message's body to [sink] without copying it twice. */
    fun appendTo(sink: MutableList<ByteArray>) {
        sink += body.copyOf()
    }
}
