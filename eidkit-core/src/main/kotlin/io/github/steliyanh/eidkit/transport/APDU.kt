/*
 * SPDX-License-Identifier: MIT
 */
package io.github.steliyanh.eidkit.transport

import io.github.steliyanh.eidkit.core.StatusWord
import io.github.steliyanh.eidkit.core.TransportError

/**
 * A command APDU, as logical fields.
 *
 * DIVERGENCE 1, AND THE REASON IS BYTE PARITY RATHER THAN TASTE
 * (docs/API-NAMES.md §1). `EIDREADER_LIBRARY_ARCHITECTURE.md` sketches
 * `transceive(ByteArray) -> ByteArray`, and the predecessor `IEIDDevice` has
 * exactly that shape. EIDKit's transport signature is
 * `transceive(CommandAPDU) -> ResponseAPDU` on both platforms instead, because
 * on iOS the bytes that reach the card are produced by CoreNFC from
 * `NFCISO7816APDU`; routing everything through a byte-array signature would have
 * put EIDKit's own encoder in that path and made the extraction capable of
 * changing what a card sees.
 *
 * So this type carries the LOGICAL fields, and additionally carries
 * [rawEncoding] for the finished byte strings secure messaging emits. The raw
 * device interface underneath — `IsoDep.transceive(ByteArray)` — keeps the
 * byte-array shape, which is also what YubiKit does.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1): safe to publish. Every property is a
 * `val`; [data] and [rawEncoding] are defensively copied on the way in and on
 * the way out, because `ByteArray` is mutable and Kotlin will not stop a caller
 * from writing into one it handed over.
 *
 * @throws TransportError from [serialize] and from the raw-encoding constructor.
 */
public class CommandAPDU(
    public val cla: Byte,
    public val ins: Byte,
    public val p1: Byte,
    public val p2: Byte,
    data: ByteArray? = null,
    public val le: Int? = null,
    rawEncoding: ByteArray? = null,
) {
    /**
     * AN EMPTY BODY IS NORMALISED TO ABSENT, AND THE TWIN MEASURED IT.
     *
     * CoreNFC reports `NFCISO7816APDU(… data: Data() …).data` as nil, verified
     * on iOS 26.0, and the iOS constructor reproduces that. It is not cosmetic:
     * secure messaging builds its DO'87' only when the body is PRESENT, so an
     * empty array surviving as "present" here would add a data object to every
     * chunked read that no card has ever seen, and the two platforms would put
     * different bytes on the wire for the same logical command.
     */
    private val dataStorage: ByteArray? = data?.takeIf { it.isNotEmpty() }?.copyOf()
    private val rawStorage: ByteArray? = rawEncoding?.copyOf()

    public val data: ByteArray? get() = dataStorage?.copyOf()

    /**
     * The exact bytes to put on the wire, when something upstream has already
     * produced them. Secure messaging emits a finished command; re-encoding it
     * from fields would be a second implementation of the encoder in the one
     * place where the bytes must not change.
     */
    public val rawEncoding: ByteArray? get() = rawStorage?.copyOf()

    /**
     * Encodes the command as ISO 7816-4 bytes.
     *
     * A command carrying [rawEncoding] is returned verbatim. Everything else is
     * built from the logical fields, choosing the short or the extended form by
     * the same rule the twin uses: extended when the body exceeds 255 bytes or
     * the expected length exceeds 256.
     *
     * ON DEVICE THIS IS NOT THE ONLY ENCODER, AND THAT IS DELIBERATE. iOS hands
     * the logical fields to `NFCISO7816APDU` and lets CoreNFC encode, so the
     * bytes CoreNFC puts on the wire are unchanged by the extraction; this
     * method is what the recording, replay and test transports serialise with,
     * and what `NFCCardTransport` on this platform will hand to
     * `IsoDep.transceive`. Its output is pinned against the twin's field by
     * field.
     *
     * @throws TransportError.CommandTooLong if the body cannot be expressed even
     *   in extended form.
     */
    public fun serialize(): ByteArray {
        rawStorage?.let { return it.copyOf() }

        val body = dataStorage ?: ByteArray(0)
        val expected = le
        val wantsExtended = body.size > SHORT_FORM_MAXIMUM_BODY || (expected ?: 0) > SHORT_FORM_MAXIMUM_LE
        val out = ArrayList<Byte>(HEADER_LENGTH + body.size + EXTENDED_LENGTH_FIELD_WIDTH)
        out.add(cla)
        out.add(ins)
        out.add(p1)
        out.add(p2)

        if (body.isNotEmpty()) {
            if (wantsExtended) {
                if (body.size > EXTENDED_FORM_MAXIMUM_BODY) {
                    throw TransportError.CommandTooLong(body.size, EXTENDED_FORM_MAXIMUM_BODY)
                }
                // spec-cite ISO 7816-4 §5.1 — the extended Lc field is a zero
                // marker byte followed by the length, most significant byte
                // first. The marker is structure, not data.
                out.add(EXTENDED_FORM_MARKER)
                out.add((body.size shr Byte.SIZE_BITS).toByte())
                out.add(body.size.toByte())
            } else {
                out.add(body.size.toByte())
            }
            body.forEach(out::add)
        }

        if (expected != null) {
            if (wantsExtended) {
                // With no body there is no Lc, so the extended form still needs
                // its marker byte before the two-byte Le (ISO 7816-4 case 2E).
                if (body.isEmpty()) {
                    out.add(EXTENDED_FORM_MARKER)
                }
                // Le of the maximum is written as zero, which is what "as much
                // as the extended form can carry" is spelled as.
                val value = if (expected >= EXTENDED_FORM_MAXIMUM_LE) 0 else expected
                out.add((value shr Byte.SIZE_BITS).toByte())
                out.add(value.toByte())
            } else {
                // Short form: 256 is written as zero, for the same reason.
                out.add(if (expected == SHORT_FORM_MAXIMUM_LE) 0 else expected.toByte())
            }
        }
        return out.toByteArray()
    }

    public companion object {
        /** CLA, INS, P1, P2. */
        private const val HEADER_LENGTH = 4

        /**
         * The zero byte that introduces an extended length field.
         *
         * spec-cite ISO 7816-4 §5.1 — structural, and generic to every ISO 7816
         * card. It says "the length that follows is three bytes wide", nothing
         * about any card's contents.
         */
        private const val EXTENDED_FORM_MARKER: Byte = 0

        /** The largest body a short-form Lc can express. */
        private const val SHORT_FORM_MAXIMUM_BODY = 255

        /** The largest response a short-form Le can ask for. */
        private const val SHORT_FORM_MAXIMUM_LE = 256

        /** The largest body an extended-form Lc can express. */
        private const val EXTENDED_FORM_MAXIMUM_BODY = 0xFFFF

        /** The largest response an extended-form Le can ask for. */
        private const val EXTENDED_FORM_MAXIMUM_LE = 65536

        /** Marker byte plus two length bytes. */
        private const val EXTENDED_LENGTH_FIELD_WIDTH = 3

        /**
         * Parses a finished command, recovering its logical fields while keeping
         * the original bytes.
         *
         * THE ORIGINAL BYTES ARE WHAT REACHES THE CARD. The parse exists so the
         * decorators above can inspect a pre-encoded command — the 6Cxx retry
         * asks whether there is an Le to correct, the length adapter asks how
         * big the body is — without anything re-deriving the bytes from the
         * fields it read. Re-encoding a secure-messaging output would be a
         * second encoder in the one place where the bytes must not change.
         *
         * IT REPRODUCES CoreNFC'S PARSE, INCLUDING TWO DETAILS THAT LOOK LIKE
         * BUGS AND ARE NOT: a short-form `Le` of zero is reported as 0 and not
         * as 256, and an extended-form `Le` of zero as 65536. Both were measured
         * on iOS 26.0, and a platform that "corrected" either would re-encode a
         * command into different bytes than the one it was handed.
         *
         * @throws TransportError.MalformedCommand if the bytes are not an APDU,
         *   or if a declared length does not match the bytes that follow it.
         */
        public fun fromRawEncoding(rawEncoding: ByteArray): CommandAPDU {
            if (rawEncoding.size < HEADER_LENGTH) {
                throw TransportError.MalformedCommand("fewer than four header bytes")
            }
            val total = rawEncoding.size
            var parsedData: ByteArray? = null
            var parsedLe: Int? = null

            when {
                // Case 1: header only, no body and no expected length.
                total == HEADER_LENGTH -> Unit

                // Case 2S: one trailing byte, and it is Le.
                total == HEADER_LENGTH + 1 -> parsedLe = rawEncoding[HEADER_LENGTH].toUnsigned()

                rawEncoding[HEADER_LENGTH] != EXTENDED_FORM_MARKER -> {
                    val lc = rawEncoding[HEADER_LENGTH].toUnsigned()
                    val bodyStart = HEADER_LENGTH + 1
                    when (total) {
                        // Case 3S: body, no Le.
                        bodyStart + lc -> parsedData = rawEncoding.copyOfRange(bodyStart, bodyStart + lc)
                        // Case 4S: body followed by a one-byte Le.
                        bodyStart + lc + 1 -> {
                            parsedData = rawEncoding.copyOfRange(bodyStart, bodyStart + lc)
                            parsedLe = rawEncoding[total - 1].toUnsigned()
                        }
                        else -> throw TransportError.MalformedCommand("short-form length does not match body")
                    }
                }

                total >= HEADER_LENGTH + EXTENDED_LENGTH_FIELD_WIDTH -> {
                    val declared = (rawEncoding[5].toUnsigned() shl Byte.SIZE_BITS) or rawEncoding[6].toUnsigned()
                    val bodyStart = HEADER_LENGTH + EXTENDED_LENGTH_FIELD_WIDTH
                    when (total) {
                        // Case 2E: the extended field was an Le, not an Lc.
                        bodyStart -> parsedLe = if (declared == 0) EXTENDED_FORM_MAXIMUM_LE else declared
                        // Case 3E: body, no Le.
                        bodyStart + declared ->
                            parsedData = rawEncoding.copyOfRange(bodyStart, bodyStart + declared)
                        // Case 4E: body followed by a two-byte Le.
                        bodyStart + declared + 2 -> {
                            parsedData = if (declared == 0) {
                                null
                            } else {
                                rawEncoding.copyOfRange(bodyStart, bodyStart + declared)
                            }
                            val tail = (rawEncoding[total - 2].toUnsigned() shl Byte.SIZE_BITS) or
                                rawEncoding[total - 1].toUnsigned()
                            parsedLe = if (tail == 0) EXTENDED_FORM_MAXIMUM_LE else tail
                        }
                        else -> throw TransportError.MalformedCommand("extended-form length does not match body")
                    }
                }

                else -> throw TransportError.MalformedCommand("truncated extended-form command")
            }

            return CommandAPDU(
                cla = rawEncoding[0],
                ins = rawEncoding[1],
                p1 = rawEncoding[2],
                p2 = rawEncoding[3],
                data = parsedData,
                le = parsedLe,
                rawEncoding = rawEncoding,
            )
        }
    }
}

/** Widens a signed `Byte` to the 0..255 the wire means by it. */
private fun Byte.toUnsigned(): Int = toInt() and 0xFF

/**
 * A response APDU: the body the card returned, and its status word.
 *
 * A TRANSPORT NEVER DECIDES THAT A STATUS WORD IS AN ERROR. It reports it
 * faithfully and the card session maps it, because the meaning of a status word
 * depends on the loaded profile.
 *
 * THREAD SAFETY (docs/API-NAMES.md §1.1): safe to publish, with [data] copied in
 * and out for the reason given on [CommandAPDU].
 */
public class ResponseAPDU(data: ByteArray, public val statusWord: StatusWord) {
    private val dataStorage: ByteArray = data.copyOf()

    public constructor(data: ByteArray, sw1: Byte, sw2: Byte) : this(data, StatusWord(sw1, sw2))

    public val data: ByteArray get() = dataStorage.copyOf()

    public val sw1: Byte get() = statusWord.sw1

    public val sw2: Byte get() = statusWord.sw2

    public val rawEncoding: ByteArray get() = dataStorage + byteArrayOf(statusWord.sw1, statusWord.sw2)

    public companion object {
        /** The status word is the last two bytes of any response. */
        private const val STATUS_WORD_LENGTH = 2

        /**
         * Splits a raw response into its body and its status word.
         *
         * A RESPONSE THAT IS NOTHING BUT A STATUS WORD IS LEGAL, not an error:
         * it is what every ISO 7816-4 case 1 and case 3 command answers. Only
         * a response too short to carry a status word at all is a failure, and
         * it is reported with the length that actually arrived so a truncated
         * link can be told apart from a silent one.
         *
         * @throws TransportError.TruncatedResponse if fewer than two bytes arrived.
         */
        public fun fromRawEncoding(rawEncoding: ByteArray): ResponseAPDU {
            if (rawEncoding.size < STATUS_WORD_LENGTH) {
                throw TransportError.TruncatedResponse(rawEncoding.size)
            }
            val split = rawEncoding.size - STATUS_WORD_LENGTH
            return ResponseAPDU(
                data = rawEncoding.copyOfRange(0, split),
                statusWord = StatusWord(rawEncoding[split], rawEncoding[split + 1]),
            )
        }
    }
}
